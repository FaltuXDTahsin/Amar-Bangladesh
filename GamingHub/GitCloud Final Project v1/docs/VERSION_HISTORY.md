# VERSION_HISTORY — GitCloud Beta v2

| Round | Previous → New | Discovered | Fixed | New tests | Test result | ZIP | SHA-256 |
|---|---|---|---|---|---|---|---|
| 1 | 2.1.0 → 2.2.0 | 15 findings (2 HIGH, 6 MEDIUM, 6 LOW, 1 INFO-skip) | 14 fixed, 1 documented skip | 49 (security-regressions.test.js) | 227 passed / 0 failed / 1 suite skipped (no GitHub creds) | gitcloud-beta-v2-round-001.zip | (computed at packaging — see CHATGPT_INDEPENDENT_REVIEW_ROUND_001.md) |
| 2 | 2.2.0 → 2.3.0 | 3 review findings (F1 share max-uses bypass, F2 production mock risk, F3 chunk size validation) tracked as R1–R9: 6 HIGH, 1 MEDIUM, 2 LOW | 9 fixed | 70 (round2-security.test.js) | 297 passed / 0 failed / 1 suite auto-skipped (no GitHub creds) | gitcloud-beta-v2-round-002.zip | (computed at packaging — see CHATGPT_INDEPENDENT_REVIEW_ROUND_002.md) |
| 3 | 2.3.0 → 2.4.0 | Full self-audit (3 sweeps): 24 findings R3-1..R3-24 (2 HIGH, 8 MEDIUM, 14 LOW/INFO) | 21 fixed, 4 documented deferrals with reasons | 68 (round3-security.test.js) | 365 passed / 0 failed / 1 suite auto-skipped (no GitHub creds) | gitcloud-beta-v2-round-003.zip | (computed at packaging — see CHATGPT_INDEPENDENT_REVIEW_ROUND_003.md) |
| 4 | 2.4.0 → 2.5.0 | Independent review NOT APPROVED: max_uses regression still present (R4-1 HIGH) + 4 follow-up audit findings in the same cycle (R4-2 MEDIUM, R4-3/4/5 LOW) | 5 fixed (production source) | 77 (round4-security.test.js) | 442 passed / 0 failed / 1 suite auto-skipped (no GitHub creds) | gitcloud-beta-v2-round-004.zip | (computed at packaging — see CHATGPT_INDEPENDENT_REVIEW_ROUND_004.md) |
| 5 | 2.5.0 → 2.6.0 | Continued audit: unbounded `request.json()` bodies on every JSON endpoint (R5-1 MEDIUM, closes known-limitation #11) + recipient folder rows exposing owner-internal path/parentId (R5-2 LOW) | 2 fixed | 18 (round5-security.test.js) | 460 passed / 0 failed / 1 suite auto-skipped (no GitHub creds) | gitcloud-beta-v2-round-005.zip | (computed at packaging — see CHATGPT_INDEPENDENT_REVIEW_ROUND_005.md) |
| 6 | 2.6.0 → 2.7.0 | Continued audit: inline share-landing upload widget prevented a CSP on worker-generated HTML (R6-1 LOW) | 1 fixed (widget externalized + CSP added) | 21 (round6-security.test.js) | 481 passed / 0 failed / 1 suite auto-skipped (no GitHub creds) | gitcloud-beta-v2-round-006.zip | (computed at packaging — see CHATGPT_INDEPENDENT_REVIEW_ROUND_006.md) |
| 7 | 2.7.0 → 2.7.0 (audit-only) | Clean audit cycle (2 sweeps): no new actionable findings; one INFO observation (dead `el`/`html` helper in app.js, zero call sites) | 0 | 0 | 481 passed / 0 failed / 1 suite auto-skipped (no GitHub creds) | gitcloud-beta-v2-round-007.zip | (computed at packaging — see CHATGPT_INDEPENDENT_REVIEW_ROUND_007.md) |
| 8 | 2.7.0 → 2.8.0 | Deployment config audit: `ADMIN_GITHUB_LOGINS` var/secret binding-name conflict (secret silently replaced by var on deploy), no `keep_vars` (dashboard variables deleted on deploy), `SESSION_SECRET` documented as REQUIRED but read by no code path, missing secret only surfaced mid-flow at the callback | 4 fixed (wrangler.jsonc keep_vars + vars/secret separation; SESSION_SECRET actually used for the OAuth login-context cookie + fail-fast pre-flight; safe secret diagnostics incl. admin-only fingerprints; docs re-synced) | 66 (secrets-config.test.js) | 547 passed / 0 failed / 1 suite auto-skipped (no GitHub creds) | gitcloud-beta-v2-round-008.zip | (computed at packaging — see CHANGELOG.md) |

Round 1 details: see CHANGELOG.md (fix narratives),
SECURITY_AUDIT_HISTORY.md (finding table S1–S16) and
TEST_HISTORY.md (exact commands and counts).

Round 2 details: see CHANGELOG.md (fix narratives),
SECURITY_AUDIT_HISTORY.md (finding table R1–R9) and
TEST_HISTORY.md (exact commands, counts and honest execution notes).

Round 3 details: see CHANGELOG.md (fix narratives),
SECURITY_AUDIT_HISTORY.md (finding table R3-1..R3-24, including the four
documented deferrals) and TEST_HISTORY.md (exact commands, counts and honest
execution notes).

Round 4 details: see CHANGELOG.md (regression analysis and fix),
SECURITY_AUDIT_HISTORY.md (R4-1 and the route consistency review) and
TEST_HISTORY.md (77 new tests, 442 total, honest execution notes).

Round 5 details: see CHANGELOG.md (JSON body cap and folder-row minimization),
SECURITY_AUDIT_HISTORY.md (R5-1/R5-2) and TEST_HISTORY.md (18 new tests, 460
total, honest execution notes).

Round 6 details: see CHANGELOG.md (externalized landing widget + CSP),
SECURITY_AUDIT_HISTORY.md (R6-1) and TEST_HISTORY.md (21 new tests, 481 total,
honest execution notes).

Round 7 details: see CHANGELOG.md (clean audit cycle), SECURITY_AUDIT_HISTORY.md
(two sweeps, no findings, INFO observation) and TEST_HISTORY.md (481/0 working
tree and extracted ZIP).

# TEST_REPORT — GitCloud Final Project v1 (v1.0.0)

Executed on **Node.js v22.24.0**, **wrangler ^3.90.0**, fresh local D1 (`rm -rf .wrangler/state && npm test`), plus `npm run build` syntax verification.

## Build Check

- `npm run build` (`node --check server.js src/worker.js public/js/app.js public/js/api.js public/js/uploader.js public/js/share-upload.js`): **PASSED**

## Automated Test Suites

| Suite | Passed | Failed | Notes |
|---|---:|---:|---|
| `tests/api.test.js` | 81 | 0 | End-to-end Worker + D1 + mock GitHub |
| `tests/github-wire.test.js` | 37 | 0 | Real Git Data client vs local HTTP emulator |
| `tests/oauth-flow.test.js` | 60 | 0 | Real OAuth flow vs local HTTP emulator |
| `tests/secrets-config.test.js` | 66 | 0 | `wrangler.jsonc` rules, key separation, fingerprints |
| `tests/security-regressions.test.js` | 49 | 0 | Round 1 security regressions |
| `tests/round2-security.test.js` | 70 | 0 | Round 2 security regressions |
| `tests/round3-security.test.js` | 68 | 0 | Round 3 security regressions |
| `tests/round4-security.test.js` | 77 | 0 | Round 4 security regressions |
| `tests/round5-security.test.js` | 18 | 0 | Round 5 security regressions |
| `tests/round6-security.test.js` | 21 | 0 | Round 6 security regressions |
| `tests/final-qa.test.js` | 38 | 0 | Final QA fixes + Node.js 22 `server.js` / `node:sqlite` smoke test |
| **Total executed** | **585** | **0** | |

## Skipped / Not Verified

- `tests/github.test.js`: **SKIPPED** — requires `GITHUB_TEST_TOKEN`, `GITHUB_TEST_OWNER`, and `GITHUB_TEST_REPO`. Not counted as passed.
- Workers `AUTH_RATE` / `SHARE_RATE` rate-limiting bindings cannot execute under local Miniflare or Node.js.
- Browser DOM automation was not executed in this headless container; frontend fixes were verified via syntax checks and static regression assertions in `tests/final-qa.test.js`.

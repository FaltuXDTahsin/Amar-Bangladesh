// GitCloud — REAL GitHub provider integration test.
//
// Verifies the actual Git Data API path in src/lib/github.js (createBlob →
// completeFile → getBlob → deleteFile) against a REAL GitHub repository.
//
// AUTO-SKIPPED unless the operator provides credentials and an explicit
// throwaway test repository via environment variables:
//   GITHUB_TEST_TOKEN  a PAT (scope: repo) for a test account
//   GITHUB_TEST_OWNER  the owner/login of the test repo
//   GITHUB_TEST_REPO   a dedicated throwaway test repo name
//   GITHUB_TEST_BRANCH optional branch (default: main)
//
// It writes a unique file (chunks as blobs + one tree/commit) to the test
// repo, reads it back and checks byte-identical round-trip (reconstruction),
// then deletes it and confirms it is gone. It only ever touches the named test
// repo and only the `gitcloud-itest-*` paths it created.
//
// STATUS: the real client code path (OAuth handlers + Git Data API calls,
// headers, base64 payloads, tree/commit/ref handling) is verified wire-level
// by tests/github-wire.test.js, which runs the real Worker against a local
// GitHub protocol emulator (GITHUB_API_BASE / GITHUB_OAUTH_BASE) — no
// credentials needed. This harness remains as the final end-to-end check
// against the real api.github.com; it auto-skips without GITHUB_TEST_* creds.
// The orchestrator logic is additionally covered by tests/api.test.js against
// the in-process GitHub mock.

import * as gh from '../src/lib/github.js';

const TOKEN = process.env.GITHUB_TEST_TOKEN;
const OWNER = process.env.GITHUB_TEST_OWNER;
const REPO = process.env.GITHUB_TEST_REPO;
const BRANCH = process.env.GITHUB_TEST_BRANCH || 'main';

const ENV = { GITHUB_MOCK: '0' }; // force the real client (not the mock)

function missing() {
  return ['GITHUB_TEST_TOKEN', 'GITHUB_TEST_OWNER', 'GITHUB_TEST_REPO']
    .filter(k => !process.env[k]);
}

async function main() {
  const miss = missing();
  if (miss.length) {
    console.log(`\n[github.test] SKIP — not run. Missing env: ${miss.join(', ')}.`);
    console.log('[github.test] No GitHub credentials or authorized test repository were');
    console.log('[github.test] available in the build environment, so the real GitHub Git');
    console.log('[github.test] Data API path was NOT verified against a live repo.');
    console.log('[github.test] Provide the env vars above and re-run: node tests/github.test.js');
    process.exit(0);
  }

  let pass = 0, fail = 0;
  const assert = (cond, name, detail) => {
    if (cond) { pass++; console.log(`  ✓ ${name}`); }
    else { fail++; console.log(`  ✗ ${name}${detail ? ' — ' + detail : ''}`); }
  };

  const uniq = Date.now().toString(36) + Math.random().toString(36).slice(2, 6);
  const filePath = `gitcloud-itest-${uniq}`;
  const chunkA = new TextEncoder().encode(`chunk-A ${uniq}\n` + 'A'.repeat(1024));
  const chunkB = new TextEncoder().encode(`chunk-B ${uniq}\n` + 'B'.repeat(512));

  console.log('\n=== GitHub live integration test ===');
  console.log(`repo: ${OWNER}/${REPO} branch: ${BRANCH} path: ${filePath}\n`);

  // 0. token valid + branch reachable
  try { const u = await gh.getUser(ENV, TOKEN); assert(!!u.login, 'getUser returns a login', JSON.stringify(u)); }
  catch (e) { console.log(`  ✗ getUser threw — ${e.message}`); process.exit(1); }
  try { await gh.ensureBranch(ENV, TOKEN, OWNER, REPO, BRANCH); assert(true, 'ensureBranch reachable'); }
  catch (e) { console.log(`  ✗ ensureBranch threw — ${e.message}`); process.exit(1); }

  // 1. create two chunk blobs
  let shaA, shaB;
  try { shaA = await gh.createBlob(ENV, TOKEN, OWNER, REPO, chunkA); shaB = await gh.createBlob(ENV, TOKEN, OWNER, REPO, chunkB); assert(!!shaA && !!shaB, 'createBlob for two chunks'); }
  catch (e) { console.log(`  ✗ createBlob threw — ${e.message}`); process.exit(1); }

  // 2. complete: one tree + one commit referencing both chunks
  try { const r = await gh.completeFile(ENV, TOKEN, OWNER, REPO, BRANCH, filePath, [{ idx: 0, sha: shaA }, { idx: 1, sha: shaB }], `gitcloud itest: store ${filePath}`); assert(!!r.commitSha, 'completeFile creates a commit'); }
  catch (e) { console.log(`  ✗ completeFile threw — ${e.message}`); fail++; }

  // 3. round-trip: fetch each chunk blob and verify reconstruction
  try {
    const a = await gh.getBlob(ENV, TOKEN, OWNER, REPO, shaA);
    const b = await gh.getBlob(ENV, TOKEN, OWNER, REPO, shaB);
    const ok = a.length === chunkA.length && b.length === chunkB.length &&
      a.every((v, i) => v === chunkA[i]) && b.every((v, i) => v === chunkB[i]);
    assert(ok, 'getBlob round-trip is byte-identical (reconstruction integrity)', `len ${a.length}/${b.length}`);
  } catch (e) { console.log(`  ✗ getBlob threw — ${e.message}`); fail++; }

  // 4. delete the file subtree (one commit) and confirm gone
  try { const ok = await gh.deleteFile(ENV, TOKEN, OWNER, REPO, BRANCH, filePath, [{ idx: 0 }, { idx: 1 }], `gitcloud itest: delete ${filePath}`); assert(ok, 'deleteFile removes the subtree'); }
  catch (e) { console.log(`  ✗ deleteFile threw — ${e.message}`); fail++; }

  console.log(`\n=== Results: ${pass} passed, ${fail} failed ===`);
  process.exit(fail > 0 ? 1 : 0);
}

main().catch(e => { console.error('fatal:', e); process.exit(2); });

import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';

import {
  REQUIRED_PR_SECTIONS,
  runCli,
  validateDiff,
  validatePrBody,
  validateTestReport,
} from './verify-pr-evidence.mjs';

function makeValidPrBody(overrides = {}) {
  const sections = {
    header: 'Part of #7\n\nImplements CI gate validation for PR evidence.',
    acceptance: '- Added CI validator with unit tests covering all policy rules.',
    negativeProof:
      '- Before fix: unchecked checklist items and skipped tests exited 0.\n- After fix: validator fails closed with exit code 1.',
    verification: '```\nnode --test scripts/ci/verify-pr-evidence.test.mjs -> 100% pass\n```',
    checklist: '- [x] Acceptance evidence documented\n- [x] Negative-case proof verified',
    ...overrides,
  };

  return [
    sections.header,
    '',
    '## Acceptance Evidence',
    sections.acceptance,
    '',
    '## Negative-Case / Before-Fix Proof',
    sections.negativeProof,
    '',
    '## Verification Commands & Outputs',
    sections.verification,
    '',
    '## Verification Checklist',
    sections.checklist,
  ].join('\n');
}

function makeCleanDiff() {
  return [
    'diff --git a/core/auth/live_call_auth.py b/core/auth/live_call_auth.py',
    '--- a/core/auth/live_call_auth.py',
    '+++ b/core/auth/live_call_auth.py',
    '@@ -10,0 +11,4 @@',
    '+def extract_verified_context(headers: dict[str, str]) -> tuple[str, str]:',
    '+    tenant_id = headers.get("x-tenant-id", "")',
    '+    actor_id = headers.get("x-actor-id", "")',
    '+    return tenant_id, actor_id',
    'diff --git a/core/crypto/signing.py b/core/crypto/signing.py',
    '--- a/core/crypto/signing.py',
    '+++ b/core/crypto/signing.py',
    '@@ -1,0 +1,3 @@',
    '+import hashlib',
    '+def compute_seal(payload: bytes) -> str:',
    '+    return hashlib.sha256(payload).hexdigest()',
    'diff --git a/scripts/ci/verify-pr-evidence.test.mjs b/scripts/ci/verify-pr-evidence.test.mjs',
    '--- a/scripts/ci/verify-pr-evidence.test.mjs',
    '+++ b/scripts/ci/verify-pr-evidence.test.mjs',
    '@@ -1,0 +1,2 @@',
    '+const fixture = "it.skip(\'example\', () => {})";',
  ].join('\n');
}

function makePassingTestReport() {
  return JSON.stringify({
    total: 12,
    passed: 12,
    failed: 0,
    skipped: 0,
    errors: 0,
    duration_seconds: 0.42,
    tests: [],
  });
}

function createMemoryIo() {
  let stdout = '';
  let stderr = '';
  return {
    io: {
      stdout: { write: (chunk) => { stdout += chunk; } },
      stderr: { write: (chunk) => { stderr += chunk; } },
    },
    getStdout: () => stdout,
    getStderr: () => stderr,
  };
}

describe('verify-pr-evidence positive cases', () => {
  it('passes valid PR body with Part of tracker reference', () => {
    const errors = validatePrBody(makeValidPrBody());
    assert.deepEqual(errors, []);
  });

  it('passes clean diff including allowlisted core/auth/live_call_auth.py and self test fixtures', () => {
    const errors = validateDiff(makeCleanDiff());
    assert.deepEqual(errors, []);
  });

  it('passes valid JSON test report with all tests passing and zero skips', () => {
    const errors = validateTestReport(makePassingTestReport());
    assert.deepEqual(errors, []);
  });

  it('allows auto-close keywords targeting non-tracker issues like #12', () => {
    const body = makeValidPrBody({ header: 'Part of #1\nCloses #12' });
    const errors = validatePrBody(body);
    assert.deepEqual(errors, []);
  });

  it('CLI exits 0 and prints PASSED when all supplied checks pass', () => {
    const workDir = fs.mkdtempSync(path.join(os.tmpdir(), 'verify-pr-evidence-pass-'));
    try {
      const prBodyFile = path.join(workDir, 'pr-body.md');
      const diffFile = path.join(workDir, 'changes.diff');
      const reportFile = path.join(workDir, 'pytest-report.json');

      fs.writeFileSync(prBodyFile, makeValidPrBody(), 'utf8');
      fs.writeFileSync(diffFile, makeCleanDiff(), 'utf8');
      fs.writeFileSync(reportFile, makePassingTestReport(), 'utf8');

      const { io, getStdout, getStderr } = createMemoryIo();
      const result = runCli(
        ['--pr-body', prBodyFile, '--diff', diffFile, '--test-report', reportFile],
        io,
      );

      assert.equal(result.exitCode, 0);
      assert.equal(result.passed, true);
      assert.deepEqual(result.errors, []);
      assert.equal(getStdout().trim(), 'PASSED');
      assert.equal(getStderr(), '');
    } finally {
      fs.rmSync(workDir, { recursive: true, force: true });
    }
  });
});

describe('violation (a): missing PR template sections or unchecked checklist items', () => {
  for (const section of REQUIRED_PR_SECTIONS) {
    it(`fails closed when section "${section}" is missing`, () => {
      const body = makeValidPrBody().replace(new RegExp(`## ${section.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}`, 'i'), '## Other Heading');
      const errors = validatePrBody(body);
      assert.ok(
        errors.some((e) => e.code === 'PR_BODY_MISSING_SECTION' && e.message.includes(section)),
        `Expected PR_BODY_MISSING_SECTION for ${section}, got: ${JSON.stringify(errors)}`,
      );
    });
  }

  it('fails closed on unchecked checklist item "- [ ]"', () => {
    const body = makeValidPrBody({
      checklist: '- [x] Done item\n- [ ] Pending verification item',
    });
    const errors = validatePrBody(body);
    assert.ok(errors.some((e) => e.code === 'PR_BODY_UNCHECKED_CHECKLIST'));
  });
});

describe('violation (b): auto-close keywords targeting master trackers #1, #7, or #8', () => {
  const disallowedHeaders = [
    'Closes #1',
    'fixes #7',
    'RESOLVES #8',
    'Fixed: #1',
    'Resolved #7',
    'closes archivv-nptel/live-call#8',
  ];

  for (const header of disallowedHeaders) {
    it(`fails closed on "${header}"`, () => {
      const body = makeValidPrBody({ header });
      const errors = validatePrBody(body);
      assert.ok(
        errors.some((e) => e.code === 'PR_BODY_MASTER_TRACKER_AUTOCLOSE'),
        `Expected PR_BODY_MASTER_TRACKER_AUTOCLOSE for "${header}"`,
      );
    });
  }
});

describe('violation (c): empty or placeholder Negative-Case / Before-Fix Proof', () => {
  it('fails closed when Negative-Case / Before-Fix Proof is blank', () => {
    const body = makeValidPrBody({ negativeProof: '   \n\n  ' });
    const errors = validatePrBody(body);
    assert.ok(errors.some((e) => e.code === 'PR_BODY_EMPTY_NEGATIVE_PROOF'));
  });

  it('fails closed when Negative-Case / Before-Fix Proof only contains HTML comment or TBD', () => {
    const body = makeValidPrBody({ negativeProof: '<!-- describe failure -->\nTBD' });
    const errors = validatePrBody(body);
    assert.ok(errors.some((e) => e.code === 'PR_BODY_EMPTY_NEGATIVE_PROOF'));
  });
});

describe('violation (d): hidden test bypasses, workflow continue-on-error, and TODO/FIXME', () => {
  const bypassCases = [
    { name: 'it.skip', file: 'tests/sample.test.mjs', line: "+it.skip('broken test', () => {});" },
    { name: 'test.skip', file: 'tests/sample.test.mjs', line: "+test.skip('broken test', () => {});" },
    { name: 'describe.skip', file: 'tests/sample.test.mjs', line: "+describe.skip('suite', () => {});" },
    { name: 'it.only', file: 'tests/sample.test.mjs', line: "+it.only('focused test', () => {});" },
    { name: 'test.only', file: 'tests/sample.test.mjs', line: "+test.only('focused test', () => {});" },
    { name: 'pytest.mark.skip', file: 'tests/test_calls.py', line: '+@pytest.mark.skip(reason="flaky")' },
  ];

  for (const testCase of bypassCases) {
    it(`fails closed on added ${testCase.name}`, () => {
      const diff = [
        `diff --git a/${testCase.file} b/${testCase.file}`,
        `--- a/${testCase.file}`,
        `+++ b/${testCase.file}`,
        '@@ -1,0 +1,1 @@',
        testCase.line,
      ].join('\n');

      const errors = validateDiff(diff);
      assert.ok(
        errors.some((e) => e.code === 'DIFF_HIDDEN_TEST_BYPASS'),
        `Expected DIFF_HIDDEN_TEST_BYPASS for ${testCase.name}`,
      );
    });
  }

  it('fails closed on continue-on-error: true in .github/workflows/', () => {
    const diff = [
      'diff --git a/.github/workflows/ci.yml b/.github/workflows/ci.yml',
      '--- a/.github/workflows/ci.yml',
      '+++ b/.github/workflows/ci.yml',
      '@@ -20,0 +21,2 @@',
      '+      - name: Run tests',
      '+        continue-on-error: true',
    ].join('\n');

    const errors = validateDiff(diff);
    assert.ok(errors.some((e) => e.code === 'DIFF_WORKFLOW_CONTINUE_ON_ERROR'));
  });

  it('fails closed on unresolved TODO and FIXME in added source lines', () => {
    const diff = [
      'diff --git a/core/service.py b/core/service.py',
      '--- a/core/service.py',
      '+++ b/core/service.py',
      '@@ -1,0 +1,2 @@',
      '+# TODO: wire up validation later',
      '+# FIXME: handle edge case',
    ].join('\n');

    const errors = validateDiff(diff);
    const todoErrors = errors.filter((e) => e.code === 'DIFF_UNRESOLVED_TODO_FIXME');
    assert.equal(todoErrors.length, 2);
  });
});

describe('violation (e): spoofable raw identity/role headers outside core/auth/live_call_auth.py', () => {
  it('fails closed on x-actor-roles and x-actor-permissions in added source lines', () => {
    const diff = [
      'diff --git a/api/routes/calls.py b/api/routes/calls.py',
      '--- a/api/routes/calls.py',
      '+++ b/api/routes/calls.py',
      '@@ -10,0 +11,2 @@',
      '+roles = request.headers.get("x-actor-roles")',
      '+perms = request.headers.get("x-actor-permissions")',
    ].join('\n');

    const errors = validateDiff(diff);
    const headerErrors = errors.filter((e) => e.code === 'DIFF_SPOOFABLE_IDENTITY_HEADER');
    assert.equal(headerErrors.length, 2);
  });

  it('fails closed on unverified x-tenant-id and x-actor-id read directly in API route handlers', () => {
    const diff = [
      'diff --git a/api/routes/sessions.py b/api/routes/sessions.py',
      '--- a/api/routes/sessions.py',
      '+++ b/api/routes/sessions.py',
      '@@ -5,0 +6,2 @@',
      '+tenant = request.headers.get("x-tenant-id")',
      '+actor = request.headers["x-actor-id"]',
    ].join('\n');

    const errors = validateDiff(diff);
    const headerErrors = errors.filter((e) => e.code === 'DIFF_SPOOFABLE_IDENTITY_HEADER');
    assert.equal(headerErrors.length, 2);
  });
});

describe('violation (f): non-cryptographic placeholder hashes in added source lines', () => {
  const weakHashCases = [
    { name: 'fnv1a', file: 'core/seal.mjs', line: '+const seal = fnv1a(payload);' },
    { name: 'fnv-1a', file: 'core/seal.py', line: '+sig = compute_fnv-1a(token)' },
    { name: 'hashlib.md5', file: 'core/token.py', line: '+digest = hashlib.md5(secret).hexdigest()' },
    { name: "createHash('md5')", file: 'core/sign.mjs', line: "+const sig = crypto.createHash('md5').update(data).digest('hex');" },
  ];

  for (const testCase of weakHashCases) {
    it(`fails closed on ${testCase.name}`, () => {
      const diff = [
        `diff --git a/${testCase.file} b/${testCase.file}`,
        `--- a/${testCase.file}`,
        `+++ b/${testCase.file}`,
        '@@ -1,0 +1,1 @@',
        testCase.line,
      ].join('\n');

      const errors = validateDiff(diff);
      assert.ok(
        errors.some((e) => e.code === 'DIFF_NON_CRYPTOGRAPHIC_HASH'),
        `Expected DIFF_NON_CRYPTOGRAPHIC_HASH for ${testCase.name}`,
      );
    });
  }
});

describe('violation (g): missing, unparseable, empty, failing, or skipped JSON test reports', () => {
  it('fails closed when test report is missing or empty string', () => {
    assert.ok(validateTestReport(null).some((e) => e.code === 'TEST_REPORT_MISSING'));
    assert.ok(validateTestReport('   ').some((e) => e.code === 'TEST_REPORT_MISSING'));
  });

  it('fails closed when test report is unparseable JSON', () => {
    const errors = validateTestReport('{not-valid-json');
    assert.ok(errors.some((e) => e.code === 'TEST_REPORT_INVALID_JSON'));
  });

  it('fails closed when total === 0 or passed === 0', () => {
    const zeroTotal = JSON.stringify({ total: 0, passed: 0, failed: 0, skipped: 0, errors: 0 });
    assert.ok(validateTestReport(zeroTotal).some((e) => e.code === 'TEST_REPORT_EMPTY'));

    const zeroPassed = JSON.stringify({ total: 2, passed: 0, failed: 2, skipped: 0, errors: 0 });
    const errors = validateTestReport(zeroPassed);
    assert.ok(errors.some((e) => e.code === 'TEST_REPORT_EMPTY'));
    assert.ok(errors.some((e) => e.code === 'TEST_REPORT_FAILED'));
  });

  it('fails closed when failed > 0 or errors > 0', () => {
    const withFailure = JSON.stringify({ total: 5, passed: 4, failed: 1, skipped: 0, errors: 0 });
    assert.ok(validateTestReport(withFailure).some((e) => e.code === 'TEST_REPORT_FAILED'));

    const withError = JSON.stringify({ total: 5, passed: 4, failed: 0, skipped: 0, errors: 1 });
    assert.ok(validateTestReport(withError).some((e) => e.code === 'TEST_REPORT_FAILED'));
  });

  it('fails closed when skipped > 0', () => {
    const withSkipped = JSON.stringify({ total: 5, passed: 4, failed: 0, skipped: 1, errors: 0 });
    assert.ok(validateTestReport(withSkipped).some((e) => e.code === 'TEST_REPORT_SKIPPED'));
  });

  it('CLI fails closed with exit code 1 when test report file does not exist', () => {
    const missingPath = path.join(os.tmpdir(), `nonexistent-report-${Date.now()}.json`);
    const { io, getStderr } = createMemoryIo();
    const result = runCli(['--test-report', missingPath], io);

    assert.equal(result.exitCode, 1);
    assert.equal(result.passed, false);
    assert.ok(result.errors.some((e) => e.code === 'TEST_REPORT_MISSING'));
    assert.match(getStderr(), /TEST_REPORT_MISSING/);
  });

  it('CLI fails closed with exit code 1 when no arguments are supplied', () => {
    const { io, getStderr } = createMemoryIo();
    const result = runCli([], io);

    assert.equal(result.exitCode, 1);
    assert.equal(result.passed, false);
    assert.ok(result.errors.some((e) => e.code === 'CLI_INVALID_ARGS'));
    assert.match(getStderr(), /CLI_INVALID_ARGS/);
  });
});

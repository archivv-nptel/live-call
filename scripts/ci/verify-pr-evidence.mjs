#!/usr/bin/env node
/**
 * CI Gate & Policy Validator for PR evidence, unified diffs, and JSON test reports.
 * Zero external dependencies (Node 20+ built-ins only).
 */

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

export const REQUIRED_PR_SECTIONS = [
  'Acceptance Evidence',
  'Negative-Case / Before-Fix Proof',
  'Verification Commands & Outputs',
  'Verification Checklist',
];

const MASTER_TRACKER_AUTOCLOSE_RE =
  /\b(?:close[sd]?|fix(?:e[sd])?|resolve[sd]?)\s*:?\s*(?:[\w.-]+\/[\w.-]+)?#(1|7|8)(?!\d)\b/i;

const UNCHECKED_CHECKLIST_RE = /^\s*[-*]\s+\[\s\]/;

const HIDDEN_TEST_BYPASS_PATTERNS = [
  { label: 'it.skip', re: /\bit\.skip\s*\(/ },
  { label: 'test.skip', re: /\btest\.skip\s*\(/ },
  { label: 'describe.skip', re: /\bdescribe\.skip\s*\(/ },
  { label: 'it.only', re: /\bit\.only\s*\(/ },
  { label: 'test.only', re: /\btest\.only\s*\(/ },
  { label: 'pytest.mark.skip', re: /\bpytest\.mark\.skip\b/ },
];

const WORKFLOW_CONTINUE_ON_ERROR_RE = /^\s*continue-on-error\s*:\s*true\b/i;

const TODO_FIXME_RE = /\b(?:TODO|FIXME)\b/;

const ALWAYS_SPOOFABLE_HEADERS_RE = /\b(x-actor-roles|x-actor-permissions)\b/i;

const UNVERIFIED_IDENTITY_HEADERS_RE = /\b(x-tenant-id|x-actor-id)\b/i;

const DIRECT_HEADER_READ_RE =
  /(?:headers\s*(?:\.\s*get\s*\(|\[)|Header\s*\(|request\.headers|req\.headers|get_header\s*\()/i;

const NON_CRYPTO_HASH_PATTERNS = [
  { label: 'fnv1a', re: /fnv[-_]?1a/i },
  { label: 'hashlib.md5', re: /\bhashlib\.md5\b/ },
  { label: "createHash('md5')", re: /\bcreateHash\s*\(\s*['"`]md5['"`]\s*\)/ },
];

const SOURCE_FILE_EXTENSIONS = new Set([
  '.py',
  '.js',
  '.mjs',
  '.cjs',
  '.ts',
  '.tsx',
  '.jsx',
  '.sh',
  '.bash',
  '.yml',
  '.yaml',
  '.sql',
  '.go',
  '.rs',
  '.java',
  '.rb',
  '.php',
  '.c',
  '.cc',
  '.cpp',
  '.h',
  '.hpp',
]);

function normalizePath(filePath) {
  return filePath ? filePath.replace(/\\/g, '/').replace(/^\.\//, '') : '';
}

function isSelfValidatorFile(filePath) {
  const normalized = normalizePath(filePath);
  return /(?:^|\/)verify-pr-evidence(?:\.test)?\.mjs$/.test(normalized);
}

function isAuthAllowlistedFile(filePath) {
  const normalized = normalizePath(filePath);
  return (
    normalized === 'core/auth/live_call_auth.py' ||
    normalized.endsWith('/core/auth/live_call_auth.py')
  );
}

function isWorkflowFile(filePath) {
  const normalized = normalizePath(filePath);
  return normalized.startsWith('.github/workflows/');
}

function isApiRouteHandlerFile(filePath) {
  const normalized = normalizePath(filePath);
  return /(?:^|\/)(?:api|routes?|handlers?|endpoints?|controllers?|views?)(?:\/|_[^/]*\.)/i.test(
    normalized,
  );
}

function isSourceFile(filePath) {
  if (!filePath) {
    return true;
  }
  const ext = path.extname(filePath).toLowerCase();
  return SOURCE_FILE_EXTENSIONS.has(ext);
}

function escapeRegExp(text) {
  return text.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function extractSectionBody(prBody, sectionTitle) {
  const lines = prBody.split(/\r?\n/);
  const headingRe = new RegExp(`^#{1,6}\\s+${escapeRegExp(sectionTitle)}\\s*:?\\s*$`, 'i');
  let startIndex = -1;

  for (let i = 0; i < lines.length; i += 1) {
    if (headingRe.test(lines[i].trim())) {
      startIndex = i + 1;
      break;
    }
  }

  if (startIndex === -1) {
    return null;
  }

  const bodyLines = [];
  for (let i = startIndex; i < lines.length; i += 1) {
    if (/^#{1,6}\s+/.test(lines[i].trim())) {
      break;
    }
    bodyLines.push(lines[i]);
  }

  return bodyLines.join('\n');
}

function hasMeaningfulProofContent(sectionText) {
  const withoutComments = sectionText.replace(/<!--[\s\S]*?-->/g, '');
  const meaningfulLines = withoutComments
    .split(/\r?\n/)
    .map((line) => line.replace(/^[\s>*-]+/, '').trim())
    .filter((line) => line.length > 0)
    .filter((line) => !/^(?:tbd|todo|n\/a|none|placeholder|\.{2,}|_+)$/i.test(line));

  return meaningfulLines.length > 0;
}

/**
 * Validate PR body markdown against required template sections, checklist completion,
 * tracker auto-close policy, and non-empty negative-case proof.
 *
 * @param {string} prBody
 * @returns {Array<{code: string, message: string, line?: number}>}
 */
export function validatePrBody(prBody) {
  const errors = [];

  if (typeof prBody !== 'string' || prBody.trim().length === 0) {
    errors.push({
      code: 'PR_BODY_EMPTY',
      message: 'PR body is empty.',
    });
    return errors;
  }

  // (a) Required PR template sections
  for (const section of REQUIRED_PR_SECTIONS) {
    const content = extractSectionBody(prBody, section);
    if (content === null) {
      errors.push({
        code: 'PR_BODY_MISSING_SECTION',
        message: `Missing required PR template section: "${section}".`,
      });
    } else if (section === 'Negative-Case / Before-Fix Proof') {
      // (c) Non-empty negative-case / before-fix proof content
      if (!hasMeaningfulProofContent(content)) {
        errors.push({
          code: 'PR_BODY_EMPTY_NEGATIVE_PROOF',
          message:
            'Section "Negative-Case / Before-Fix Proof" is present but contains no substantive proof content.',
        });
      }
    }
  }

  const lines = prBody.split(/\r?\n/);

  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i];
    const lineNumber = i + 1;

    // (a) Unchecked checklist items
    if (UNCHECKED_CHECKLIST_RE.test(line)) {
      errors.push({
        code: 'PR_BODY_UNCHECKED_CHECKLIST',
        message: `Unchecked checklist item on line ${lineNumber}: ${line.trim()}`,
        line: lineNumber,
      });
    }

    // (b) Auto-close keywords targeting master tracker issues #1, #7, or #8
    const autoCloseMatch = line.match(MASTER_TRACKER_AUTOCLOSE_RE);
    if (autoCloseMatch) {
      errors.push({
        code: 'PR_BODY_MASTER_TRACKER_AUTOCLOSE',
        message: `Disallowed auto-close keyword targeting master tracker #${autoCloseMatch[1]} on line ${lineNumber}. Use "Part of #${autoCloseMatch[1]}" instead.`,
        line: lineNumber,
      });
    }
  }

  return errors;
}

/**
 * Validate newly added lines (`+` lines) in a unified diff for:
 * (d) Hidden test bypasses, workflow continue-on-error, unresolved TODO/FIXME
 * (e) Spoofable raw identity/role headers outside core/auth/live_call_auth.py
 * (f) Non-cryptographic placeholder hashes in newly added source lines
 *
 * @param {string} diffText
 * @returns {Array<{code: string, message: string, file?: string, line?: number}>}
 */
export function validateDiff(diffText) {
  const errors = [];

  if (typeof diffText !== 'string' || diffText.trim().length === 0) {
    return errors;
  }

  const lines = diffText.split(/\r?\n/);
  let currentFile = '';
  let currentNewLine = 0;

  for (const rawLine of lines) {
    if (rawLine.startsWith('diff --git ')) {
      currentNewLine = 0;
      continue;
    }

    if (rawLine.startsWith('+++ ')) {
      const target = rawLine.slice(4).trim();
      if (target === '/dev/null') {
        currentFile = '';
      } else {
        currentFile = normalizePath(target.replace(/^b\//, ''));
      }
      continue;
    }

    if (rawLine.startsWith('--- ')) {
      continue;
    }

    const hunkMatch = rawLine.match(/^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@/);
    if (hunkMatch) {
      currentNewLine = Number.parseInt(hunkMatch[1], 10);
      continue;
    }

    if (rawLine.startsWith(' ')) {
      currentNewLine += 1;
      continue;
    }

    if (!rawLine.startsWith('+')) {
      continue;
    }

    const addedLine = rawLine.slice(1);
    const lineNumber = currentNewLine > 0 ? currentNewLine : undefined;
    currentNewLine += 1;

    // Ignore self-validator files so pattern definitions & test fixtures do not self-trigger
    if (isSelfValidatorFile(currentFile)) {
      continue;
    }

    // (d) Workflow continue-on-error: true
    if (isWorkflowFile(currentFile) && WORKFLOW_CONTINUE_ON_ERROR_RE.test(addedLine)) {
      errors.push({
        code: 'DIFF_WORKFLOW_CONTINUE_ON_ERROR',
        message: `Disallowed "continue-on-error: true" in workflow ${currentFile}${lineNumber ? `:${lineNumber}` : ''}.`,
        file: currentFile,
        line: lineNumber,
      });
    }

    if (!isSourceFile(currentFile)) {
      continue;
    }

    // (d) Hidden test bypasses
    for (const pattern of HIDDEN_TEST_BYPASS_PATTERNS) {
      if (pattern.re.test(addedLine)) {
        errors.push({
          code: 'DIFF_HIDDEN_TEST_BYPASS',
          message: `Hidden test bypass "${pattern.label}" detected in ${currentFile || 'diff'}${lineNumber ? `:${lineNumber}` : ''}.`,
          file: currentFile || undefined,
          line: lineNumber,
        });
      }
    }

    // (d) Unresolved TODO / FIXME in newly added source lines
    if (TODO_FIXME_RE.test(addedLine)) {
      errors.push({
        code: 'DIFF_UNRESOLVED_TODO_FIXME',
        message: `Unresolved TODO/FIXME detected in ${currentFile || 'diff'}${lineNumber ? `:${lineNumber}` : ''}.`,
        file: currentFile || undefined,
        line: lineNumber,
      });
    }

    // (e) Spoofable raw identity/role headers outside core/auth/live_call_auth.py
    if (!isAuthAllowlistedFile(currentFile)) {
      const alwaysSpoofableMatch = addedLine.match(ALWAYS_SPOOFABLE_HEADERS_RE);
      if (alwaysSpoofableMatch) {
        errors.push({
          code: 'DIFF_SPOOFABLE_IDENTITY_HEADER',
          message: `Spoofable identity/role header "${alwaysSpoofableMatch[1]}" detected outside core/auth/live_call_auth.py in ${currentFile || 'diff'}${lineNumber ? `:${lineNumber}` : ''}.`,
          file: currentFile || undefined,
          line: lineNumber,
        });
      } else {
        const unverifiedIdentityMatch = addedLine.match(UNVERIFIED_IDENTITY_HEADERS_RE);
        if (
          unverifiedIdentityMatch &&
          (isApiRouteHandlerFile(currentFile) || DIRECT_HEADER_READ_RE.test(addedLine))
        ) {
          errors.push({
            code: 'DIFF_SPOOFABLE_IDENTITY_HEADER',
            message: `Unverified identity header "${unverifiedIdentityMatch[1]}" read directly outside core/auth/live_call_auth.py in ${currentFile || 'diff'}${lineNumber ? `:${lineNumber}` : ''}.`,
            file: currentFile || undefined,
            line: lineNumber,
          });
        }
      }
    }

    // (f) Non-cryptographic placeholder hashes
    for (const pattern of NON_CRYPTO_HASH_PATTERNS) {
      if (pattern.re.test(addedLine)) {
        errors.push({
          code: 'DIFF_NON_CRYPTOGRAPHIC_HASH',
          message: `Non-cryptographic placeholder hash "${pattern.label}" detected in ${currentFile || 'diff'}${lineNumber ? `:${lineNumber}` : ''}.`,
          file: currentFile || undefined,
          line: lineNumber,
        });
      }
    }
  }

  return errors;
}

function isNonNegativeInteger(value) {
  return typeof value === 'number' && Number.isInteger(value) && value >= 0;
}

/**
 * Validate a JSON test report string (or parsed object) for completeness and zero failures/skips.
 *
 * @param {string | Record<string, unknown> | null | undefined} reportInput
 * @returns {Array<{code: string, message: string}>}
 */
export function validateTestReport(reportInput) {
  const errors = [];

  if (reportInput === null || reportInput === undefined) {
    errors.push({
      code: 'TEST_REPORT_MISSING',
      message: 'Test report is missing.',
    });
    return errors;
  }

  let report = reportInput;
  if (typeof reportInput === 'string') {
    if (reportInput.trim().length === 0) {
      errors.push({
        code: 'TEST_REPORT_MISSING',
        message: 'Test report content is empty.',
      });
      return errors;
    }

    try {
      report = JSON.parse(reportInput);
    } catch (err) {
      errors.push({
        code: 'TEST_REPORT_INVALID_JSON',
        message: `Test report is not valid JSON: ${err instanceof Error ? err.message : String(err)}`,
      });
      return errors;
    }
  }

  if (typeof report !== 'object' || report === null || Array.isArray(report)) {
    errors.push({
      code: 'TEST_REPORT_INVALID_JSON',
      message: 'Test report JSON root must be an object.',
    });
    return errors;
  }

  const requiredFields = ['total', 'passed', 'failed', 'skipped', 'errors'];
  for (const field of requiredFields) {
    if (!isNonNegativeInteger(report[field])) {
      errors.push({
        code: 'TEST_REPORT_INVALID_SCHEMA',
        message: `Test report field "${field}" must be a non-negative integer.`,
      });
    }
  }

  if (errors.length > 0) {
    return errors;
  }

  if (report.total === 0 || report.passed === 0) {
    errors.push({
      code: 'TEST_REPORT_EMPTY',
      message: `Test report has insufficient executed/passing tests (total=${report.total}, passed=${report.passed}).`,
    });
  }

  if (report.failed > 0 || report.errors > 0) {
    errors.push({
      code: 'TEST_REPORT_FAILED',
      message: `Test report contains failures or errors (failed=${report.failed}, errors=${report.errors}).`,
    });
  }

  if (report.skipped > 0) {
    errors.push({
      code: 'TEST_REPORT_SKIPPED',
      message: `Test report contains skipped tests (skipped=${report.skipped}).`,
    });
  }

  return errors;
}

function parseCliArgs(argv) {
  const parsed = {
    prBodyPath: null,
    diffPath: null,
    testReportPath: null,
    errors: [],
  };

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--pr-body' || arg === '--diff' || arg === '--test-report') {
      const next = argv[i + 1];
      if (!next || next.startsWith('--')) {
        parsed.errors.push({
          code: 'CLI_INVALID_ARGS',
          message: `Missing file path argument after ${arg}.`,
        });
        continue;
      }
      if (arg === '--pr-body') {
        parsed.prBodyPath = next;
      } else if (arg === '--diff') {
        parsed.diffPath = next;
      } else if (arg === '--test-report') {
        parsed.testReportPath = next;
      }
      i += 1;
    } else {
      parsed.errors.push({
        code: 'CLI_INVALID_ARGS',
        message: `Unknown CLI argument: ${arg}`,
      });
    }
  }

  if (
    parsed.errors.length === 0 &&
    !parsed.prBodyPath &&
    !parsed.diffPath &&
    !parsed.testReportPath
  ) {
    parsed.errors.push({
      code: 'CLI_INVALID_ARGS',
      message:
        'At least one of --pr-body <file>, --diff <file>, or --test-report <file> must be provided.',
    });
  }

  return parsed;
}

function readInputFile(filePath, missingCode) {
  try {
    return { content: fs.readFileSync(filePath, 'utf8'), error: null };
  } catch (err) {
    return {
      content: null,
      error: {
        code: missingCode,
        message: `Unable to read file "${filePath}": ${err instanceof Error ? err.message : String(err)}`,
      },
    };
  }
}

/**
 * Execute the CI gate CLI with provided arguments and optional IO streams.
 *
 * @param {string[]} argv
 * @param {{ stdout?: { write: (s: string) => void }, stderr?: { write: (s: string) => void } }} [io]
 * @returns {{ exitCode: number, passed: boolean, errors: Array<{code: string, message: string, file?: string, line?: number}> }}
 */
export function runCli(argv, io = {}) {
  const stdout = io.stdout ?? process.stdout;
  const stderr = io.stderr ?? process.stderr;
  const parsed = parseCliArgs(argv);
  const errors = [...parsed.errors];

  if (parsed.prBodyPath) {
    const res = readInputFile(parsed.prBodyPath, 'PR_BODY_FILE_UNREADABLE');
    if (res.error) {
      errors.push(res.error);
    } else {
      errors.push(...validatePrBody(res.content));
    }
  }

  if (parsed.diffPath) {
    const res = readInputFile(parsed.diffPath, 'DIFF_FILE_UNREADABLE');
    if (res.error) {
      errors.push(res.error);
    } else {
      errors.push(...validateDiff(res.content));
    }
  }

  if (parsed.testReportPath) {
    const res = readInputFile(parsed.testReportPath, 'TEST_REPORT_MISSING');
    if (res.error) {
      errors.push(res.error);
    } else {
      errors.push(...validateTestReport(res.content));
    }
  }

  if (errors.length === 0) {
    stdout.write('PASSED\n');
    return { exitCode: 0, passed: true, errors: [] };
  }

  stderr.write(`FAILED (${errors.length} violation${errors.length === 1 ? '' : 's'})\n`);
  stderr.write(`${JSON.stringify({ status: 'FAILED', errors }, null, 2)}\n`);
  return { exitCode: 1, passed: false, errors };
}

const isMainModule =
  Boolean(process.argv[1]) &&
  path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url));

if (isMainModule) {
  const result = runCli(process.argv.slice(2));
  process.exitCode = result.exitCode;
}

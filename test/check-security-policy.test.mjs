/**
 * SR2-5: check_security_policy tests (5 tests)
 * 4 unit tests (no fs I/O beyond temp files), 1 integration test (real .codeslick.yml).
 */

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { writeFileSync, mkdirSync, rmSync } from 'fs';
import { join } from 'path';
import { tmpdir } from 'os';
import { handleCheckSecurityPolicy } from '../dist/tools/policy.js';

// ─── Test helpers ─────────────────────────────────────────────────────────────

function makeTmpDir() {
  const dir = join(tmpdir(), `codeslick-policy-test-${Date.now()}`);
  mkdirSync(dir, { recursive: true });
  return dir;
}

function cleanup(dir) {
  try { rmSync(dir, { recursive: true, force: true }); } catch { /* ignore */ }
}

// ─── Tests ────────────────────────────────────────────────────────────────────

test('check_security_policy: no policy file — reports defaults', async () => {
  const dir = makeTmpDir();
  try {
    const result = await handleCheckSecurityPolicy({ policy_path: dir });
    const text = result.content[0].text;

    assert.ok(text.includes('No .codeslick.yml found'), `Expected "No .codeslick.yml found" in:\n${text}`);
    assert.ok(text.includes('Using global defaults'), `Expected defaults message in:\n${text}`);
    assert.ok(text.includes('Fail CLI on: critical'), `Expected default CLI threshold in:\n${text}`);
  } finally {
    cleanup(dir);
  }
});

test('check_security_policy: valid policy — reports thresholds and overrides', async () => {
  const dir = makeTmpDir();
  try {
    writeFileSync(join(dir, '.codeslick.yml'), `
version: "1"
thresholds:
  fail_cli_on: [critical, high]
  block_pr_on: [critical]
  max_findings: 20
overrides:
  - rule: CS-JS-001
    suppress: true
    reason: "Parameterized queries used exclusively"
  - rule: CS-TS-011
    severity: critical
`.trim());

    const result = await handleCheckSecurityPolicy({ policy_path: dir });
    const text = result.content[0].text;

    assert.ok(text.includes('Status:** VALID'), `Expected VALID in:\n${text}`);
    assert.ok(text.includes('critical, high'), `Expected fail_cli_on in:\n${text}`);
    assert.ok(text.includes('Max findings: 20'), `Expected max_findings in:\n${text}`);
    assert.ok(text.includes('CS-JS-001'), `Expected suppressed check in:\n${text}`);
    assert.ok(text.includes('suppressed'), `Expected suppress label in:\n${text}`);
    assert.ok(text.includes('CS-TS-011'), `Expected remapped check in:\n${text}`);
  } finally {
    cleanup(dir);
  }
});

test('check_security_policy: invalid YAML — reports parse error, does not throw', async () => {
  const dir = makeTmpDir();
  try {
    writeFileSync(join(dir, '.codeslick.yml'), `
version: "1"
prohibit:
  - pattern: [invalid yaml
    message: test
`.trim());

    const result = await handleCheckSecurityPolicy({ policy_path: dir });
    const text = result.content[0].text;

    assert.ok(text.includes('INVALID'), `Expected INVALID status in:\n${text}`);
    // Tool must not throw — fail open
    assert.ok(typeof text === 'string' && text.length > 0);
  } finally {
    cleanup(dir);
  }
});

test('check_security_policy: invalid schema (bad version) — reports validation errors', async () => {
  const dir = makeTmpDir();
  try {
    writeFileSync(join(dir, '.codeslick.yml'), `
version: "2"
prohibit:
  - pattern: "console\\.log"
    message: "No console.log in production"
`.trim());

    const result = await handleCheckSecurityPolicy({ policy_path: dir });
    const text = result.content[0].text;

    assert.ok(text.includes('INVALID'), `Expected INVALID status in:\n${text}`);
    assert.ok(text.includes('version'), `Expected version error in:\n${text}`);
  } finally {
    cleanup(dir);
  }
});

test('check_security_policy: no args — uses CWD, does not throw', async () => {
  // CWD is the mcp-server package dir during test run — no .codeslick.yml expected there
  const result = await handleCheckSecurityPolicy({});
  const text = result.content[0].text;

  assert.ok(typeof text === 'string' && text.length > 0, 'Should return non-empty text');
  // Either found a policy (project root has one) or reports defaults — both are valid
  assert.ok(
    text.includes('CodeSlick Security Policy'),
    `Expected header in:\n${text}`
  );
});

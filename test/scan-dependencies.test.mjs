/**
 * SR1-5: scan_dependencies tests (3 tests)
 * Mocks global fetch to avoid hitting OSV.dev in CI.
 */

import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { handleScanDependencies } from '../dist/tools/dependencies.js';

// ---- fetch mock helpers ----

function makeLodashResponse() {
  return {
    ok: true,
    json: async () => ({
      vulns: [
        {
          id: 'CVE-2019-10744',
          aliases: ['CVE-2019-10744'],
          summary: 'Prototype Pollution in lodash',
          database_specific: { severity: 'HIGH' },
          affected: [{ versions: ['4.17.15'] }],
        },
      ],
    }),
  };
}

function makeEmptyResponse() {
  return { ok: true, json: async () => ({ vulns: [] }) };
}

// Stored original fetch
let originalFetch;

before(() => {
  originalFetch = global.fetch;
});

after(() => {
  global.fetch = originalFetch;
});

test('scan_dependencies: npm lodash 4.17.15 — reports CVE', async () => {
  global.fetch = async () => makeLodashResponse();

  const content = JSON.stringify({
    name: 'test-app',
    version: '1.0.0',
    dependencies: { lodash: '4.17.15' },
  });

  const result = await handleScanDependencies({ content, type: 'npm' });
  const text = result.content[0].text;

  assert.match(text, /lodash/);
  assert.match(text, /CVE-2019-10744/);
  assert.match(text, /Prototype Pollution/i);
});

test('scan_dependencies: pip clean deps — no vulnerabilities', async () => {
  global.fetch = async () => makeEmptyResponse();

  const result = await handleScanDependencies({
    content: 'httpx==0.27.0\npydantic==2.6.0\n',
    type: 'pip',
  });
  const text = result.content[0].text;

  assert.match(text, /no known vulnerabilities|\[PASS\]/i);
});

test('scan_dependencies: unsupported type — throws', async () => {
  await assert.rejects(
    () => handleScanDependencies({ content: 'foo', type: 'ruby' }),
    /Unsupported type/i
  );
});

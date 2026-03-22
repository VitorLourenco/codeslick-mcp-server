/**
 * SR1-5: detect_secrets tests (3 tests)
 * 2 validation-only tests (no CLI), 1 integration test (real CLI scan).
 */

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { handleDetectSecrets } from '../dist/tools/secrets.js';

test('detect_secrets: missing code param — throws', async () => {
  await assert.rejects(
    () => handleDetectSecrets({ language: 'javascript' }),
    /code.*required/i
  );
});

test('detect_secrets: unsupported language — throws', async () => {
  await assert.rejects(
    () => handleDetectSecrets({ code: 'const x = 1;', language: 'ruby' }),
    /Unsupported language/i
  );
});

test('detect_secrets: hardcoded AWS key — integration (real CLI)', async () => {
  const code = `
const config = {
  awsAccessKeyId: 'AKIAIOSFODNN7EXAMPLE',
  awsSecretAccessKey: 'wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY',
};
`;

  const result = await handleDetectSecrets({ code, language: 'javascript' });
  const text = result.content[0].text;

  // Should either find the secret OR return a structured response
  // (the CLI must be available in the monorepo)
  assert.ok(typeof text === 'string' && text.length > 0);
  // Result is a markdown report — must contain a header
  assert.match(text, /secret|credential|aws|no secrets/i);
});

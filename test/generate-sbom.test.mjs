/**
 * SR1-5: generate_sbom tests (2 tests)
 * Pure in-process — no mocking needed.
 */

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { handleGenerateSBOM } from '../dist/tools/sbom.js';

test('generate_sbom: npm package.json — both formats, correct PURLs', async () => {
  const content = JSON.stringify({
    name: 'my-app',
    version: '2.0.0',
    dependencies: {
      express: '4.18.2',
      lodash: '4.17.21',
    },
  });

  const result = await handleGenerateSBOM({ content, type: 'npm', format: 'both' });
  const text = result.content[0].text;

  // Summary line
  assert.match(text, /\*\*Components:\*\* 2/);
  assert.match(text, /SPDX 2\.3/);
  assert.match(text, /CycloneDX 1\.4/);

  // PURLs
  assert.match(text, /pkg:npm\/express@4\.18\.2/);
  assert.match(text, /pkg:npm\/lodash@4\.17\.21/);

  // SPDX structure
  assert.match(text, /spdxVersion.*SPDX-2\.3/);
  assert.match(text, /SPDXRef-RootPackage/);

  // CycloneDX structure
  assert.match(text, /bomFormat.*CycloneDX/);
  assert.match(text, /specVersion.*1\.4/);
  assert.match(text, /urn:uuid:/);
});

test('generate_sbom: pip requirements.txt — cyclonedx only', async () => {
  const content = `requests==2.31.0\nfastapi>=0.100.0\n# comment line\n`;

  const result = await handleGenerateSBOM({ content, type: 'pip', format: 'cyclonedx' });
  const text = result.content[0].text;

  assert.match(text, /\*\*Components:\*\* 2/);
  assert.match(text, /pkg:pypi\/requests@2\.31\.0/);
  assert.match(text, /pkg:pypi\/fastapi@0\.100\.0/);

  // Should NOT include SPDX section
  assert.doesNotMatch(text, /## SPDX 2\.3/);
  assert.match(text, /## CycloneDX 1\.4/);
});

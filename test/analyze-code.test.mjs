/**
 * SR1-5: analyze_code tests (3 tests)
 * 2 validation-only tests (no CLI), 1 integration test (real CLI scan).
 */

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { handleAnalyzeCode } from '../dist/tools/analyze.js';

test('analyze_code: missing code param — throws', async () => {
  await assert.rejects(
    () => handleAnalyzeCode({ language: 'javascript' }),
    /code.*required/i
  );
});

test('analyze_code: unsupported language — throws', async () => {
  await assert.rejects(
    () => handleAnalyzeCode({ code: 'x = 1', language: 'ruby' }),
    /Unsupported language/i
  );
});

test('analyze_code: SQL injection in Python — integration (real CLI)', async () => {
  const code = `
import sqlite3

def get_user(username):
    conn = sqlite3.connect('db.sqlite3')
    cursor = conn.cursor()
    query = "SELECT * FROM users WHERE username='" + username + "'"
    cursor.execute(query)
    return cursor.fetchone()
`;

  const result = await handleAnalyzeCode({ code, language: 'python' });
  const text = result.content[0].text;

  assert.ok(typeof text === 'string' && text.length > 0);
  // Must return a structured analysis report
  assert.match(text, /sql|injection|security|score/i);
});

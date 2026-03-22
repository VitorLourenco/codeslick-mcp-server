/**
 * SR1-5: generate_ai_bom tests (5 tests)
 * Pure in-process — no mocking needed.
 */

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { handleGenerateAIBom } from '../dist/tools/ai-bom.js';

test('generate_ai_bom: detects OpenAI provider, API key, and call type', async () => {
  const code = `
import OpenAI from 'openai';
const client = new OpenAI({ apiKey: process.env.OPENAI_API_KEY });
const resp = await client.chat.completions.create({
  model: 'gpt-4o',
  messages: [{ role: 'user', content: 'hi' }],
});
`;

  const result = await handleGenerateAIBom({ code, filename: 'chat.ts' });
  const text = result.content[0].text;

  assert.match(text, /openai/);
  assert.match(text, /chat\.completions\.create|completions\.create|client-init/);
  assert.match(text, /OPENAI_API_KEY/);
  assert.doesNotMatch(text, /No AI components detected/);
});

test('generate_ai_bom: detects MCP server.tool() registrations with names', async () => {
  const code = `
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
const server = new McpServer({ name: 'test', version: '1.0.0' });
server.tool('get_weather', { city: z.string() }, async ({ city }) => ({}));
server.tool('search_web', { q: z.string() }, async ({ q }) => ({}));
`;

  const result = await handleGenerateAIBom({ code, filename: 'server.ts' });
  const text = result.content[0].text;

  assert.match(text, /get_weather/);
  assert.match(text, /search_web/);
  assert.match(text, /MCP Tool Registrations/);
  assert.match(text, /\*\*MCP tool registrations:\*\* 3/); // 2 server.tool + 1 McpServer
});

test('generate_ai_bom: detects Python Anthropic + CrewAI framework', async () => {
  const code = `
import anthropic
from crewai import Agent, Task, Crew
import os

client = anthropic.Anthropic(api_key=os.environ.get('ANTHROPIC_API_KEY'))
message = client.messages.create(model='claude-opus-4-6', max_tokens=1024, messages=[])
`;

  const result = await handleGenerateAIBom({ code, filename: 'agent.py' });
  const text = result.content[0].text;

  assert.match(text, /anthropic/);
  assert.match(text, /CrewAI/);
  assert.match(text, /ANTHROPIC_API_KEY/);
});

test('generate_ai_bom: multi-file aggregation across 3 files', async () => {
  const result = await handleGenerateAIBom({
    files: {
      'api/chat.ts': `import { streamText } from 'ai';\nstreamText({ model: openai('gpt-4o'), messages: [] });`,
      'lib/tools.ts': `import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';\nconst server = new McpServer({name:'t',version:'1'});\nserver.tool('ping', {}, async () => ({}));`,
      '.env.example': `OPENAI_API_KEY=sk-...\nANTHROPIC_API_KEY=sk-ant-...\n`,
    },
  });
  const text = result.content[0].text;

  assert.match(text, /\*\*Files scanned:\*\* 3/);
  assert.match(text, /OPENAI_API_KEY/);
  assert.match(text, /ANTHROPIC_API_KEY/);
  assert.match(text, /ping/); // named MCP tool
});

test('generate_ai_bom: clean code produces no false positives', async () => {
  const code = `
import express from 'express';
import { readFileSync } from 'fs';

const app = express();
app.get('/health', (req, res) => res.json({ ok: true }));
app.listen(3000, () => console.log('Server running'));
`;

  const result = await handleGenerateAIBom({ code, filename: 'server.ts' });
  const text = result.content[0].text;

  assert.match(text, /No AI components detected/);
  assert.match(text, /\*\*AI providers detected:\*\* none/);
  assert.match(text, /\*\*Agent frameworks detected:\*\* none/);
  assert.match(text, /\*\*MCP tool registrations:\*\* 0/);
});

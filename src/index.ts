#!/usr/bin/env node
/**
 * CodeSlick MCP Server for Claude Code
 *
 * Exposes CodeSlick's security analysis capabilities as MCP tools:
 * - analyze_code: 306 security checks across 5 languages
 * - scan_dependencies: npm/pip/maven/go dependency analysis
 * - generate_sbom: SPDX/CycloneDX bill of materials
 * - detect_secrets: 38 hardcoded secret patterns
 * - generate_ai_bom: AI Bill of Materials (models, MCP tools, frameworks, API keys)
 */

import { Server } from '@modelcontextprotocol/sdk/server/index.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import {
  CallToolRequestSchema,
  ListToolsRequestSchema,
} from '@modelcontextprotocol/sdk/types.js';

import { analyzeCodeTool, handleAnalyzeCode } from './tools/analyze.js';
import { scanDependenciesTool, handleScanDependencies } from './tools/dependencies.js';
import { generateSBOMTool, handleGenerateSBOM } from './tools/sbom.js';
import { detectSecretsTool, handleDetectSecrets } from './tools/secrets.js';
import { generateAIBomTool, handleGenerateAIBom } from './tools/ai-bom.js';
import { checkSecurityPolicyTool, handleCheckSecurityPolicy } from './tools/policy.js';

const server = new Server(
  {
    name: 'codeslick-mcp-server',
    version: '1.4.0',
  },
  {
    capabilities: {
      tools: {},
    },
  }
);

/**
 * Handler for listing available tools
 */
server.setRequestHandler(ListToolsRequestSchema, async () => {
  return {
    tools: [
      analyzeCodeTool,
      scanDependenciesTool,
      generateSBOMTool,
      detectSecretsTool,
      generateAIBomTool,
      checkSecurityPolicyTool,
    ],
  };
});

/**
 * Handler for tool execution
 */
server.setRequestHandler(CallToolRequestSchema, async (request) => {
  const { name, arguments: args } = request.params;

  try {
    switch (name) {
      case 'analyze_code':
        return await handleAnalyzeCode(args);

      case 'scan_dependencies':
        return await handleScanDependencies(args);

      case 'generate_sbom':
        return await handleGenerateSBOM(args);

      case 'detect_secrets':
        return await handleDetectSecrets(args);

      case 'generate_ai_bom':
        return await handleGenerateAIBom(args);

      case 'check_security_policy':
        return await handleCheckSecurityPolicy(args as Record<string, unknown>);

      default:
        throw new Error(`Unknown tool: ${name}`);
    }
  } catch (error) {
    const errorMessage = error instanceof Error ? error.message : String(error);
    return {
      content: [
        {
          type: 'text',
          text: `Error: ${errorMessage}`,
        },
      ],
      isError: true,
    };
  }
});

/**
 * Start the server
 */
async function main() {
  const transport = new StdioServerTransport();
  await server.connect(transport);
  console.error('CodeSlick MCP Server running on stdio');
}

main().catch((error) => {
  console.error('Fatal error in main():', error);
  process.exit(1);
});

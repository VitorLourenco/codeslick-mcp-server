/**
 * generate_ai_bom Tool
 *
 * Generates an AI Bill of Materials (AI-BOM) from source code — a structured
 * inventory of all AI components in a codebase:
 *
 *   1. AI model API calls  — OpenAI, Anthropic, Gemini, Ollama, HuggingFace, etc.
 *   2. MCP tool registrations — server.tool(), @Tool decorator, MCP SDK imports
 *   3. Agent framework imports — LangChain, AutoGen, CrewAI, Mastra, LlamaIndex, etc.
 *   4. AI API keys in env    — OPENAI_API_KEY, ANTHROPIC_API_KEY, etc.
 *
 * Architecture: pure in-process regex pattern matching — no CLI shell-out, no network.
 * Works on single files or multi-file content passed as a map.
 *
 * Output: JSON { models, mcp_tools, agent_frameworks, ai_apis } + markdown summary
 */

const MCP_VERSION = '1.4.0';

// ==================== TYPES ====================

export interface AIModel {
  provider: string;
  model: string | null;
  callType: string;
  line: number;
  file: string;
}

export interface MCPTool {
  name: string | null;
  registrationPattern: string;
  line: number;
  file: string;
}

export interface AgentFramework {
  name: string;
  importPath: string;
  line: number;
  file: string;
}

export interface AIApiKey {
  keyName: string;
  provider: string;
  line: number;
  file: string;
}

export interface AIBomResult {
  models: AIModel[];
  mcp_tools: MCPTool[];
  agent_frameworks: AgentFramework[];
  ai_apis: AIApiKey[];
}

// ==================== PATTERNS ====================

// AI model API call patterns
const MODEL_PATTERNS: Array<{
  provider: string;
  callType: string;
  regex: RegExp;
  modelGroup?: number;
}> = [
  // OpenAI
  {
    provider: 'openai',
    callType: 'chat.completions.create',
    regex: /openai[._]?(?:client)?\.chat\.completions\.create\s*\(\s*\{[^}]*model\s*:\s*["'`]([^"'`]+)["'`]/gi,
    modelGroup: 1,
  },
  {
    provider: 'openai',
    callType: 'completions.create',
    regex: /new\s+OpenAI\s*\(|openai\.completions\.create|openai\.chat\.completions/gi,
  },
  {
    provider: 'openai',
    callType: 'client-init',
    regex: /from\s+['"]openai['"]\s*;?\s*\n(?:.*\n){0,5}.*new\s+OpenAI/gi,
  },
  // Anthropic
  {
    provider: 'anthropic',
    callType: 'messages.create',
    regex: /anthropic[._]?(?:client)?\.messages\.create\s*\(\s*\{[^}]*model\s*:\s*["'`]([^"'`]+)["'`]/gi,
    modelGroup: 1,
  },
  {
    provider: 'anthropic',
    callType: 'client-init',
    regex: /new\s+Anthropic\s*\(|from\s+['"]@anthropic-ai\/sdk['"]/gi,
  },
  // Google Gemini
  {
    provider: 'google',
    callType: 'generateContent',
    regex: /genai\.getGenerativeModel\s*\(\s*\{[^}]*model\s*:\s*["'`]([^"'`]+)["'`]/gi,
    modelGroup: 1,
  },
  {
    provider: 'google',
    callType: 'client-init',
    regex: /from\s+['"]@google\/generative-ai['"]|from\s+['"]@google-cloud\/aiplatform['"]|GoogleGenerativeAI/gi,
  },
  // Ollama
  {
    provider: 'ollama',
    callType: 'generate',
    regex: /ollama\.(?:generate|chat)\s*\(\s*\{[^}]*model\s*:\s*["'`]([^"'`]+)["'`]/gi,
    modelGroup: 1,
  },
  {
    provider: 'ollama',
    callType: 'client-init',
    regex: /from\s+['"]ollama['"]|new\s+Ollama\s*\(/gi,
  },
  // HuggingFace
  {
    provider: 'huggingface',
    callType: 'inference',
    regex: /HfInference\s*\(|InferenceClient\s*\(|from\s+['"]@huggingface\/inference['"]/gi,
  },
  {
    provider: 'huggingface',
    callType: 'hub',
    regex: /from\s+['"]@huggingface\/hub['"]|hf_hub_download/gi,
  },
  // Azure OpenAI
  {
    provider: 'azure-openai',
    callType: 'client-init',
    regex: /AzureOpenAI\s*\(|from\s+['"]openai['"][^;]*AzureOpenAI|AZURE_OPENAI/gi,
  },
  // Cohere
  {
    provider: 'cohere',
    callType: 'generate',
    regex: /cohere\.generate\s*\(|CohereClient\s*\(|from\s+['"]cohere-ai['"]/gi,
  },
  // Mistral
  {
    provider: 'mistral',
    callType: 'client-init',
    regex: /MistralClient\s*\(|from\s+['"]@mistralai\/mistralai['"]/gi,
  },
  // Groq
  {
    provider: 'groq',
    callType: 'client-init',
    regex: /new\s+Groq\s*\(|from\s+['"]groq['"]|groq\.chat\.completions/gi,
  },
  // Replicate
  {
    provider: 'replicate',
    callType: 'run',
    regex: /replicate\.run\s*\(|new\s+Replicate\s*\(/gi,
  },
  // Together AI
  {
    provider: 'together',
    callType: 'completions',
    regex: /Together\s*\(|from\s+['"]together-ai['"]/gi,
  },
  // Python-specific: openai (import openai / from openai import)
  {
    provider: 'openai',
    callType: 'python-import',
    regex: /^import\s+openai|^from\s+openai\s+import/gm,
  },
  // Python: anthropic
  {
    provider: 'anthropic',
    callType: 'python-import',
    regex: /^import\s+anthropic|^from\s+anthropic\s+import/gm,
  },
  // Python: google.generativeai
  {
    provider: 'google',
    callType: 'python-import',
    regex: /^import\s+google\.generativeai|^from\s+google(?:\.generativeai)?\s+import/gm,
  },
  // Python: ollama
  {
    provider: 'ollama',
    callType: 'python-import',
    regex: /^import\s+ollama|^from\s+ollama\s+import/gm,
  },
  // Python: transformers (HuggingFace)
  {
    provider: 'huggingface',
    callType: 'transformers',
    regex: /^from\s+transformers\s+import|^import\s+transformers/gm,
  },
  // Vercel AI SDK
  {
    provider: 'vercel-ai',
    callType: 'streamText/generateText',
    regex: /from\s+['"]ai['"]|streamText\s*\(|generateText\s*\(|generateObject\s*\(/gi,
  },
  // OpenRouter
  {
    provider: 'openrouter',
    callType: 'client-init',
    regex: /openrouter\.ai|OPENROUTER_API_KEY/gi,
  },
];

// MCP tool registration patterns
const MCP_TOOL_PATTERNS: Array<{
  pattern: string;
  regex: RegExp;
  nameGroup?: number;
}> = [
  {
    pattern: 'server.tool()',
    regex: /server\.tool\s*\(\s*["'`]([^"'`]+)["'`]/gi,
    nameGroup: 1,
  },
  {
    pattern: 'server.setRequestHandler',
    regex: /server\.setRequestHandler\s*\(/gi,
  },
  {
    pattern: '@Tool decorator',
    regex: /@Tool\s*\(\s*\{[^}]*name\s*:\s*["'`]([^"'`]+)["'`]/gi,
    nameGroup: 1,
  },
  {
    pattern: 'MCP SDK import',
    regex: /from\s+['"]@modelcontextprotocol\/sdk['"]/gi,
  },
  {
    pattern: 'McpServer',
    regex: /new\s+McpServer\s*\(|McpServer\s*\{/gi,
  },
  {
    pattern: 'FastMCP',
    regex: /FastMCP\s*\(|from\s+['"]fastmcp['"]/gi,
  },
  {
    pattern: 'mcp.tool() — Python',
    regex: /mcp\.tool\s*\(\s*\)|@mcp\.tool/gi,
  },
  {
    pattern: 'Tool() — Python',
    regex: /Tool\s*\(\s*name\s*=\s*["']([^"']+)["']/gi,
    nameGroup: 1,
  },
];

// Agent framework import patterns
const AGENT_FRAMEWORK_PATTERNS: Array<{
  name: string;
  importPath: string;
  regex: RegExp;
}> = [
  // LangChain JS
  { name: 'LangChain.js', importPath: 'langchain', regex: /from\s+['"]langchain(?:\/[^'"]*)?['"]/gi },
  { name: 'LangChain.js', importPath: '@langchain/core', regex: /from\s+['"]@langchain\/(?:core|community|openai|anthropic)['"]/gi },
  // LangChain Python
  { name: 'LangChain', importPath: 'langchain', regex: /^(?:from|import)\s+langchain/gm },
  // LlamaIndex JS
  { name: 'LlamaIndex.TS', importPath: 'llamaindex', regex: /from\s+['"]llamaindex['"]/gi },
  // LlamaIndex Python
  { name: 'LlamaIndex', importPath: 'llama_index', regex: /^(?:from|import)\s+llama_index/gm },
  // AutoGen
  { name: 'AutoGen', importPath: 'autogen', regex: /^(?:from|import)\s+autogen|from\s+['"]autogen['"]/gm },
  // CrewAI
  { name: 'CrewAI', importPath: 'crewai', regex: /^(?:from|import)\s+crewai|from\s+['"]crewai['"]/gm },
  // Mastra
  { name: 'Mastra', importPath: '@mastra/core', regex: /from\s+['"]@mastra\/(?:core|agent|tools)['"]/gi },
  // Semantic Kernel
  { name: 'Semantic Kernel', importPath: 'semantic-kernel', regex: /from\s+['"]semantic-kernel['"]|SemanticKernel/gi },
  // Haystack
  { name: 'Haystack', importPath: 'haystack', regex: /^(?:from|import)\s+haystack/gm },
  // DSPy
  { name: 'DSPy', importPath: 'dspy', regex: /^(?:from|import)\s+dspy/gm },
  // Pydantic AI
  { name: 'PydanticAI', importPath: 'pydantic_ai', regex: /^(?:from|import)\s+pydantic_ai/gm },
  // Vercel AI SDK (agent usage)
  { name: 'Vercel AI SDK', importPath: 'ai', regex: /from\s+['"]ai['"].*(?:agent|tool|pipeline)/gi },
  // BeeAgent
  { name: 'BeeAgent', importPath: 'bee-agent-framework', regex: /from\s+['"]bee-agent-framework['"]/gi },
  // Agentkit
  { name: 'Agentkit', importPath: '@coinbase/agentkit', regex: /from\s+['"]@coinbase\/agentkit['"]/gi },
];

// AI API key env var patterns
const AI_API_KEY_PATTERNS: Array<{
  keyName: string;
  provider: string;
  regex: RegExp;
}> = [
  { keyName: 'OPENAI_API_KEY', provider: 'openai', regex: /OPENAI_API_KEY/g },
  { keyName: 'ANTHROPIC_API_KEY', provider: 'anthropic', regex: /ANTHROPIC_API_KEY/g },
  { keyName: 'GOOGLE_API_KEY / GOOGLE_GENERATIVE_AI_API_KEY', provider: 'google', regex: /GOOGLE_(?:API_KEY|GENERATIVE_AI_API_KEY|GEMINI_API_KEY)/g },
  { keyName: 'GEMINI_API_KEY', provider: 'google', regex: /GEMINI_API_KEY/g },
  { keyName: 'COHERE_API_KEY', provider: 'cohere', regex: /COHERE_API_KEY/g },
  { keyName: 'MISTRAL_API_KEY', provider: 'mistral', regex: /MISTRAL_API_KEY/g },
  { keyName: 'GROQ_API_KEY', provider: 'groq', regex: /GROQ_API_KEY/g },
  { keyName: 'TOGETHER_API_KEY', provider: 'together', regex: /TOGETHER_API_KEY/g },
  { keyName: 'REPLICATE_API_TOKEN', provider: 'replicate', regex: /REPLICATE_API_TOKEN/g },
  { keyName: 'HUGGINGFACE_API_KEY / HF_TOKEN', provider: 'huggingface', regex: /(?:HUGGINGFACE_API_KEY|HF_TOKEN|HUGGINGFACEHUB_API_TOKEN)/g },
  { keyName: 'AZURE_OPENAI_API_KEY', provider: 'azure-openai', regex: /AZURE_OPENAI_API_KEY/g },
  { keyName: 'OPENROUTER_API_KEY', provider: 'openrouter', regex: /OPENROUTER_API_KEY/g },
  { keyName: 'PERPLEXITY_API_KEY', provider: 'perplexity', regex: /PERPLEXITY_API_KEY/g },
  { keyName: 'FIREWORKS_API_KEY', provider: 'fireworks', regex: /FIREWORKS_API_KEY/g },
  { keyName: 'DEEPSEEK_API_KEY', provider: 'deepseek', regex: /DEEPSEEK_API_KEY/g },
];

// ==================== DETECTION ====================

function getLineNumber(content: string, index: number): number {
  return content.slice(0, index).split('\n').length;
}

function detectModels(content: string, filename: string): AIModel[] {
  const results: AIModel[] = [];
  const seen = new Set<string>();

  for (const pat of MODEL_PATTERNS) {
    const regex = new RegExp(pat.regex.source, pat.regex.flags);
    let match: RegExpExecArray | null;
    while ((match = regex.exec(content)) !== null) {
      const model = pat.modelGroup ? (match[pat.modelGroup] || null) : null;
      const line = getLineNumber(content, match.index);
      const key = `${pat.provider}:${pat.callType}:${line}`;
      if (!seen.has(key)) {
        seen.add(key);
        results.push({
          provider: pat.provider,
          model,
          callType: pat.callType,
          line,
          file: filename,
        });
      }
    }
  }

  return results;
}

function detectMCPTools(content: string, filename: string): MCPTool[] {
  const results: MCPTool[] = [];
  const seen = new Set<string>();

  for (const pat of MCP_TOOL_PATTERNS) {
    const regex = new RegExp(pat.regex.source, pat.regex.flags);
    let match: RegExpExecArray | null;
    while ((match = regex.exec(content)) !== null) {
      const name = pat.nameGroup ? (match[pat.nameGroup] || null) : null;
      const line = getLineNumber(content, match.index);
      const key = `${pat.pattern}:${line}`;
      if (!seen.has(key)) {
        seen.add(key);
        results.push({
          name,
          registrationPattern: pat.pattern,
          line,
          file: filename,
        });
      }
    }
  }

  return results;
}

function detectAgentFrameworks(content: string, filename: string): AgentFramework[] {
  const results: AgentFramework[] = [];
  const seen = new Set<string>();

  for (const pat of AGENT_FRAMEWORK_PATTERNS) {
    const regex = new RegExp(pat.regex.source, pat.regex.flags);
    let match: RegExpExecArray | null;
    while ((match = regex.exec(content)) !== null) {
      const line = getLineNumber(content, match.index);
      const key = `${pat.name}:${line}`;
      if (!seen.has(key)) {
        seen.add(key);
        results.push({
          name: pat.name,
          importPath: pat.importPath,
          line,
          file: filename,
        });
      }
    }
  }

  return results;
}

function detectAIApiKeys(content: string, filename: string): AIApiKey[] {
  const results: AIApiKey[] = [];
  const seen = new Set<string>();

  for (const pat of AI_API_KEY_PATTERNS) {
    const regex = new RegExp(pat.regex.source, pat.regex.flags);
    let match: RegExpExecArray | null;
    while ((match = regex.exec(content)) !== null) {
      const line = getLineNumber(content, match.index);
      const key = `${pat.keyName}:${line}:${filename}`;
      if (!seen.has(key)) {
        seen.add(key);
        results.push({
          keyName: pat.keyName,
          provider: pat.provider,
          line,
          file: filename,
        });
      }
    }
  }

  return results;
}

function scanFile(filename: string, content: string): AIBomResult {
  return {
    models: detectModels(content, filename),
    mcp_tools: detectMCPTools(content, filename),
    agent_frameworks: detectAgentFrameworks(content, filename),
    ai_apis: detectAIApiKeys(content, filename),
  };
}

function mergeResults(results: AIBomResult[]): AIBomResult {
  return {
    models: results.flatMap(r => r.models),
    mcp_tools: results.flatMap(r => r.mcp_tools),
    agent_frameworks: results.flatMap(r => r.agent_frameworks),
    ai_apis: results.flatMap(r => r.ai_apis),
  };
}

// ==================== FORMATTER ====================

function dedupe<T extends { provider?: string; name?: string; importPath?: string }>(
  items: T[],
  keyFn: (item: T) => string
): T[] {
  const seen = new Set<string>();
  return items.filter(item => {
    const k = keyFn(item);
    if (seen.has(k)) return false;
    seen.add(k);
    return true;
  });
}

function formatBOMResult(bom: AIBomResult, fileCount: number): string {
  const uniqueProviders = [...new Set(bom.models.map(m => m.provider))];
  const uniqueFrameworks = [...new Set(bom.agent_frameworks.map(f => f.name))];
  const uniqueApiKeys = [...new Set(bom.ai_apis.map(k => k.provider))];
  const namedTools = bom.mcp_tools.filter(t => t.name !== null);

  let output = `# CodeSlick AI Bill of Materials\n\n`;
  output += `**Files scanned:** ${fileCount}\n`;
  output += `**AI providers detected:** ${uniqueProviders.length > 0 ? uniqueProviders.join(', ') : 'none'}\n`;
  output += `**Agent frameworks detected:** ${uniqueFrameworks.length > 0 ? uniqueFrameworks.join(', ') : 'none'}\n`;
  output += `**MCP tool registrations:** ${bom.mcp_tools.length}\n`;
  output += `**AI API keys referenced:** ${uniqueApiKeys.length > 0 ? uniqueApiKeys.join(', ') : 'none'}\n\n`;

  // AI Models
  if (bom.models.length > 0) {
    output += `## AI Model API Calls\n\n`;
    output += `| Provider | Model | Call Type | File | Line |\n`;
    output += `|----------|-------|-----------|------|------|\n`;
    const deduped = dedupe(bom.models, m => `${m.provider}:${m.model}:${m.callType}:${m.file}:${m.line}`);
    for (const m of deduped) {
      output += `| ${m.provider} | ${m.model || '—'} | \`${m.callType}\` | \`${m.file}\` | ${m.line} |\n`;
    }
    output += `\n`;
  }

  // MCP Tools
  if (bom.mcp_tools.length > 0) {
    output += `## MCP Tool Registrations\n\n`;
    output += `| Tool Name | Registration Pattern | File | Line |\n`;
    output += `|-----------|---------------------|------|------|\n`;
    for (const t of bom.mcp_tools) {
      output += `| ${t.name ? `\`${t.name}\`` : '—'} | ${t.registrationPattern} | \`${t.file}\` | ${t.line} |\n`;
    }
    output += `\n`;
    if (namedTools.length > 0) {
      output += `**Named tools found:** ${namedTools.map(t => `\`${t.name}\``).join(', ')}\n\n`;
    }
  }

  // Agent Frameworks
  if (bom.agent_frameworks.length > 0) {
    output += `## Agent Frameworks\n\n`;
    output += `| Framework | Import Path | File | Line |\n`;
    output += `|-----------|-------------|------|------|\n`;
    const deduped = dedupe(bom.agent_frameworks, f => `${f.name}:${f.file}`);
    for (const f of deduped) {
      output += `| ${f.name} | \`${f.importPath}\` | \`${f.file}\` | ${f.line} |\n`;
    }
    output += `\n`;
  }

  // AI API Keys
  if (bom.ai_apis.length > 0) {
    output += `## AI API Keys Referenced\n\n`;
    output += `| Key Name | Provider | File | Line |\n`;
    output += `|----------|----------|------|------|\n`;
    const deduped = dedupe(bom.ai_apis, k => `${k.keyName}:${k.file}`);
    for (const k of deduped) {
      output += `| \`${k.keyName}\` | ${k.provider} | \`${k.file}\` | ${k.line} |\n`;
    }
    output += `\n`;
  }

  if (bom.models.length === 0 && bom.mcp_tools.length === 0 && bom.agent_frameworks.length === 0 && bom.ai_apis.length === 0) {
    output += `No AI components detected in the provided code.\n\n`;
    output += `This tool detects: OpenAI/Anthropic/Gemini/Ollama API calls, MCP tool registrations, LangChain/AutoGen/CrewAI/Mastra imports, and AI API key references.\n`;
  }

  output += `---\n**Generated by** codeslick-mcp-server@${MCP_VERSION}\n`;

  return output;
}

// ==================== TOOL DEFINITION ====================

export const generateAIBomTool = {
  name: 'generate_ai_bom',
  description:
    'Generate an AI Bill of Materials (AI-BOM) from source code. Detects and inventories: (1) AI model API calls — OpenAI, Anthropic, Gemini, Ollama, HuggingFace, Cohere, Mistral, Groq, Azure OpenAI, and more; (2) MCP tool registrations — server.tool(), FastMCP, @Tool decorators, MCP SDK imports; (3) Agent framework imports — LangChain, AutoGen, CrewAI, Mastra, LlamaIndex, DSPy, Haystack, PydanticAI; (4) AI API key references — OPENAI_API_KEY, ANTHROPIC_API_KEY, GEMINI_API_KEY, and 14 others. Accepts single-file code or a map of filename→content for multi-file scanning.',
  readOnlyHint: true,
  inputSchema: {
    type: 'object',
    properties: {
      code: {
        type: 'string',
        description: 'Source code to scan (single file). Use "files" for multi-file scanning.',
      },
      filename: {
        type: 'string',
        description: 'Filename for the code parameter (e.g., "index.ts", "agent.py"). Defaults to "file".',
      },
      files: {
        type: 'object',
        description: 'Map of filename → file content for multi-file scanning. Use instead of "code" when scanning multiple files.',
        additionalProperties: { type: 'string' },
      },
    },
  },
};

// ==================== HANDLER ====================

export async function handleGenerateAIBom(args: any) {
  const { code, filename = 'file', files } = args;

  if (!code && !files) {
    throw new Error('Either "code" (single file) or "files" (filename→content map) is required');
  }

  let bom: AIBomResult;
  let fileCount: number;

  if (files && typeof files === 'object') {
    // Multi-file mode
    const entries = Object.entries(files) as [string, string][];
    if (entries.length === 0) {
      throw new Error('"files" map is empty — provide at least one filename→content entry');
    }
    const perFile = entries.map(([fname, content]) => {
      if (typeof content !== 'string') {
        throw new Error(`File content for "${fname}" must be a string`);
      }
      return scanFile(fname, content);
    });
    bom = mergeResults(perFile);
    fileCount = entries.length;
  } else {
    // Single-file mode
    if (typeof code !== 'string') {
      throw new Error('"code" must be a string');
    }
    bom = scanFile(filename, code);
    fileCount = 1;
  }

  const output = formatBOMResult(bom, fileCount);

  return {
    content: [{ type: 'text', text: output }],
  };
}

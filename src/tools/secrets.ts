/**
 * detect_secrets Tool
 *
 * Detects hardcoded secrets and credentials in source code:
 * - 38 secret patterns (API keys, passwords, tokens, certificates)
 * - AWS, GitHub, Stripe, Heroku, SendGrid, and more provider keys
 * - Database connection strings and passwords
 * - JWT secrets, private keys, OAuth tokens
 *
 * Architecture: shells out to CodeSlick CLI, same pattern as analyze_code.
 * Runs full scan and filters for credentials/secrets findings.
 */

import { exec } from 'child_process';
import { promisify } from 'util';
import { writeFile, unlink } from 'fs/promises';
import { join } from 'path';
import { tmpdir } from 'os';

const execAsync = promisify(exec);

// Secret-related category keywords — used to filter the full scan output
const SECRET_CATEGORY_KEYWORDS = [
  'credential',
  'secret',
  'password',
  'api-key',
  'hardcoded-aws',
  'hardcoded-database',
  'jwt',
  'token',
  'private-key',
  'encryption-key',
];

function isSecretCategory(category: string): boolean {
  const lower = category.toLowerCase();
  return SECRET_CATEGORY_KEYWORDS.some(k => lower.includes(k));
}

export const detectSecretsTool = {
  name: 'detect_secrets',
  description:
    'Detect hardcoded secrets, API keys, passwords, and credentials in source code. Scans 38 secret patterns including AWS keys, GitHub tokens, database passwords, private keys, JWT tokens, and more. Returns matches with severity, pattern type, and remediation guidance.',
  readOnlyHint: true,
  inputSchema: {
    type: 'object',
    properties: {
      code: {
        type: 'string',
        description: 'Source code to scan for secrets',
      },
      language: {
        type: 'string',
        enum: ['javascript', 'typescript', 'python', 'java', 'go', 'terraform', 'kubernetes'],
        description: 'Programming language (optional — helps with context-aware filtering)',
      },
      filename: {
        type: 'string',
        description: 'Optional filename for context (e.g., "config.py")',
      },
    },
    required: ['code'],
  },
};

export async function handleDetectSecrets(args: any) {
  const { code, language = 'javascript', filename = 'code' } = args;

  if (!code || typeof code !== 'string') {
    throw new Error('Parameter "code" is required and must be a string');
  }

  const validLanguages = ['javascript', 'typescript', 'python', 'java', 'go', 'terraform', 'kubernetes'];
  if (!validLanguages.includes(language)) {
    throw new Error(
      `Unsupported language: ${language}. Supported: ${validLanguages.join(', ')}`
    );
  }

  let tmpFile: string | null = null;

  try {
    // Determine scan directory — prefer git root's .codeslick-tmp, fall back to OS tmpdir
    // (Claude Desktop / Cursor launch from Finder/Dock with restricted PATH and cwd=/")
    const { execSync } = await import('child_process');
    const { existsSync } = await import('fs');
    let scanDir: string;
    let useGitRoot = false;

    try {
      const gitRoot = execSync('git rev-parse --show-toplevel', { encoding: 'utf-8' }).trim();
      scanDir = join(gitRoot, '.codeslick-tmp');
      useGitRoot = true;
    } catch {
      scanDir = tmpdir();
    }

    if (useGitRoot) {
      try {
        await import('fs').then(fs => fs.promises.mkdir(scanDir, { recursive: true }));
      } catch {
        // Directory already exists
      }
    }

    // Resolve absolute path to codeslick binary — PATH is restricted in GUI-launched apps
    const candidatePaths = [
      '/opt/homebrew/bin/codeslick',  // macOS Apple Silicon (Homebrew)
      '/usr/local/bin/codeslick',     // macOS Intel (Homebrew)
      '/usr/bin/codeslick',           // Linux system install
    ];
    const codeslickBin = candidatePaths.find(p => existsSync(p)) ?? 'codeslick';

    const ext = getFileExtension(language);
    tmpFile = join(scanDir, `codeslick-secrets-${Date.now()}.${ext}`);
    await writeFile(tmpFile, code, 'utf-8');

    const fileName = tmpFile.replace(scanDir + '/', '');

    let stdout = '';
    try {
      const output = await execAsync(
        `cd "${scanDir}" && "${codeslickBin}" scan "${fileName}" --all --json 2>&1`
      );
      stdout = output.stdout;
    } catch (error: any) {
      // Exit code 1 is expected when vulnerabilities are found
      if (error.code === 1 && error.stdout) {
        stdout = error.stdout;
      } else {
        throw error;
      }
    }

    // Extract JSON from output using brace-counting parser (same as analyze_code)
    const lines = stdout.split('\n');
    let jsonLines: string[] = [];
    let inJson = false;
    let braceCount = 0;

    for (const line of lines) {
      if (line.startsWith('[TRIAGE]') || line.startsWith('┌') || line.startsWith('│') || line.startsWith('└')) {
        continue;
      }

      if (!inJson && line.trim().startsWith('{')) {
        inJson = true;
        braceCount = 0;
      }

      if (inJson) {
        jsonLines.push(line);
        for (const char of line) {
          if (char === '{') braceCount++;
          if (char === '}') braceCount--;
        }
        if (braceCount === 0) break;
      }
    }

    if (jsonLines.length === 0) {
      throw new Error('No JSON output found from CLI');
    }

    const result = JSON.parse(jsonLines.join('\n'));
    const output = formatSecretsResult(result, language, filename);

    return {
      content: [{ type: 'text', text: output }],
    };
  } catch (error) {
    throw new Error(`Secrets scan failed: ${error instanceof Error ? error.message : String(error)}`);
  } finally {
    if (tmpFile) {
      try {
        await unlink(tmpFile);
      } catch {
        // Ignore cleanup errors
      }
    }
  }
}

function getFileExtension(language: string): string {
  const extensions: Record<string, string> = {
    javascript: 'js',
    typescript: 'ts',
    python: 'py',
    java: 'java',
    go: 'go',
    terraform: 'tf',
    kubernetes: 'yaml',
  };
  return extensions[language] || 'js';
}

function formatSecretsResult(result: any, language: string, filename: string): string {
  const files = result.files || [];
  const allVulns = files.flatMap((f: any) => f.vulnerabilities || []);

  // Filter to secrets/credentials findings only
  const secrets = allVulns.filter((v: any) => {
    const cat = (v.category || v.message || '').toLowerCase();
    return isSecretCategory(cat);
  });

  // Also surface any vuln whose message contains secret-related keywords
  // (catches findings where category field is absent)
  const messageKeywords = ['hardcoded', 'secret', 'password', 'credential', 'api key', 'token', 'private key'];
  const messageMatches = allVulns.filter((v: any) => {
    if (secrets.includes(v)) return false; // already captured
    const msg = (v.message || '').toLowerCase();
    return messageKeywords.some(k => msg.includes(k));
  });

  const allSecrets = [...secrets, ...messageMatches];

  let output = `# CodeSlick Secrets Detection Report\n\n`;
  output += `**File:** ${filename}\n`;
  output += `**Language:** ${language}\n`;
  output += `**Secrets Found:** ${allSecrets.length}\n\n`;

  if (allSecrets.length === 0) {
    output += `[PASS] No hardcoded secrets or credentials detected.\n\n`;
    output += `Scanned for: API keys (AWS, GitHub, Stripe, Heroku, SendGrid), `;
    output += `database passwords, JWT secrets, private keys, OAuth tokens, `;
    output += `and 32 additional secret patterns.\n`;
    return output;
  }

  // Group by severity
  const critical = allSecrets.filter((v: any) => v.severity === 'critical');
  const high = allSecrets.filter((v: any) => v.severity === 'high');
  const medium = allSecrets.filter((v: any) => v.severity === 'medium');
  const low = allSecrets.filter((v: any) => v.severity === 'low');

  output += `## Findings\n\n`;
  if (critical.length > 0) output += `[CRITICAL]: ${critical.length}\n`;
  if (high.length > 0) output += `[HIGH]: ${high.length}\n`;
  if (medium.length > 0) output += `[MEDIUM]: ${medium.length}\n`;
  if (low.length > 0) output += `[LOW]: ${low.length}\n`;
  output += `\n---\n\n`;

  const ordered = [...critical, ...high, ...medium, ...low];

  ordered.forEach((vuln: any, index: number) => {
    output += `### ${index + 1}. ${vuln.message}\n\n`;
    output += `**Severity:** ${vuln.severity.toUpperCase()}\n`;
    if (vuln.line) output += `**Line:** ${vuln.line}\n`;
    if (vuln.cvssScore) output += `**CVSS:** ${vuln.cvssScore}/10\n`;
    if (vuln.cwe) output += `**CWE:** ${vuln.cwe}\n`;
    output += `\n**Recommendation:** ${vuln.suggestion}\n`;

    if (vuln.remediation) {
      output += `\n**Fix:**\n`;
      output += `\`\`\`${language}\n`;
      output += `// Before:\n${vuln.remediation.before}\n\n`;
      output += `// After:\n${vuln.remediation.after}\n`;
      output += `\`\`\`\n`;
      if (vuln.remediation.explanation) {
        output += `${vuln.remediation.explanation}\n`;
      }
    }

    output += `\n---\n\n`;
  });

  output += `**Next steps:** Rotate any exposed credentials immediately. `;
  output += `Use environment variables or a secrets manager (HashiCorp Vault, AWS Secrets Manager, Doppler) `;
  output += `instead of hardcoding values in source code.\n`;

  return output;
}

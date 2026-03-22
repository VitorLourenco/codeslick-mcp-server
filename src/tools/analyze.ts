/**
 * analyze_code Tool
 *
 * Runs CodeSlick's comprehensive security analysis on source code:
 * - 306 security checks across 5 languages
 * - OWASP 2025 compliance (95% coverage)
 * - CVSS 3.1 scoring (3.1-9.8 range)
 * - CWE/PCI-DSS mappings
 * - AI code detection (164 signals)
 */

import { exec } from 'child_process';
import { promisify } from 'util';
import { writeFile, unlink } from 'fs/promises';
import { tmpdir } from 'os';
import { join } from 'path';

const execAsync = promisify(exec);

export const analyzeCodeTool = {
  name: 'analyze_code',
  description:
    'Analyze source code for security vulnerabilities, code quality issues, and AI-generated code. Supports JavaScript, TypeScript, Python, Java, Go, Terraform, and Kubernetes YAML. Returns detailed vulnerability report with severity, CVSS scores, OWASP mappings, and remediation guidance.',
  readOnlyHint: true,
  inputSchema: {
    type: 'object',
    properties: {
      code: {
        type: 'string',
        description: 'The source code to analyze',
      },
      language: {
        type: 'string',
        enum: ['javascript', 'typescript', 'python', 'java', 'go', 'terraform', 'kubernetes'],
        description: 'Programming language or IaC format',
      },
      filename: {
        type: 'string',
        description: 'Optional filename for context (e.g., "app.py", "deployment.yaml")',
      },
    },
    required: ['code', 'language'],
  },
};

export async function handleAnalyzeCode(args: any) {
  const { code, language, filename = 'code' } = args;

  if (!code || typeof code !== 'string') {
    throw new Error('Parameter "code" is required and must be a string');
  }

  if (!language || typeof language !== 'string') {
    throw new Error('Parameter "language" is required and must be a string');
  }

  const validLanguages = ['javascript', 'typescript', 'python', 'java', 'go', 'terraform', 'kubernetes'];
  if (!validLanguages.includes(language)) {
    throw new Error(
      `Unsupported language: ${language}. Supported: ${validLanguages.join(', ')}`
    );
  }

  let tmpFile: string | null = null;

  try {
    // Create temporary file with code
    // Use .codeslick-tmp directory in repo root
    const ext = getFileExtension(language);

    // Determine temp directory:
    // - Prefer git repo root's .codeslick-tmp (preserves project context)
    // - Fall back to OS tmpdir (Claude Desktop / non-git environments where cwd may be /)
    const { execSync } = await import('child_process');
    let scanDir: string;
    let useGitRoot = false;

    try {
      const gitRoot = execSync('git rev-parse --show-toplevel', { encoding: 'utf-8' }).trim();
      scanDir = join(gitRoot, '.codeslick-tmp');
      useGitRoot = true;
    } catch {
      // Not in a git repo, or cwd is inaccessible (e.g. Claude Desktop runs from /)
      // Use OS temp directory — always exists and writable
      scanDir = tmpdir();
    }

    // Create tmp directory if it doesn't exist (only needed for git root variant)
    if (useGitRoot) {
      try {
        await import('fs').then(fs => fs.promises.mkdir(scanDir, { recursive: true }));
      } catch {
        // Directory might already exist, that's fine
      }
    }

    tmpFile = join(scanDir, `codeslick-mcp-${Date.now()}.${ext}`);
    await writeFile(tmpFile, code, 'utf-8');

    // Run CLI from scanDir using just the filename (avoids path resolution issues)
    const fileName = tmpFile.replace(scanDir + '/', '');

    // Resolve codeslick binary path
    // When launched from Finder/Dock (Claude Desktop, Cursor), PATH is restricted and
    // doesn't include /opt/homebrew/bin. Use absolute path to avoid "command not found".
    // Try common locations in priority order; fall back to npx if none found.
    const { existsSync } = await import('fs');
    const candidatePaths = [
      '/opt/homebrew/bin/codeslick',  // macOS Apple Silicon (Homebrew)
      '/usr/local/bin/codeslick',     // macOS Intel (Homebrew)
      '/usr/bin/codeslick',           // Linux system install
    ];
    const codeslickBin = candidatePaths.find(p => existsSync(p)) ?? 'codeslick';

    // Run CLI - note: CLI exits with code 1 when vulnerabilities are found, which is expected
    let stdout = '';
    try {
      const output = await execAsync(
        `cd "${scanDir}" && "${codeslickBin}" scan "${fileName}" --json 2>&1`
      );
      stdout = output.stdout;
    } catch (error: any) {
      // Exit code 1 is expected when vulnerabilities are found - use stdout from error
      if (error.code === 1 && error.stdout) {
        stdout = error.stdout;
      } else {
        throw error;
      }
    }


    // Extract JSON from output (filter out update notifications and debug logs)
    // The JSON output is the last complete JSON object in the output
    // Skip debug lines that start with [TRIAGE] or other prefixes
    const lines = stdout.split('\n');
    let jsonLines: string[] = [];
    let inJson = false;
    let braceCount = 0;

    for (const line of lines) {
      //Skip debug/log lines
      if (line.startsWith('[TRIAGE]') || line.startsWith('┌') || line.startsWith('│') || line.startsWith('└')) {
        continue;
      }

      // Detect JSON start
      if (!inJson && line.trim().startsWith('{')) {
        inJson = true;
        braceCount = 0;
      }

      if (inJson) {
        jsonLines.push(line);
        // Count braces to find JSON end
        for (const char of line) {
          if (char === '{') braceCount++;
          if (char === '}') braceCount--;
        }

        // JSON object complete
        if (braceCount === 0) {
          break;
        }
      }
    }

    if (jsonLines.length === 0) {
      throw new Error('No JSON output found from CLI');
    }

    const jsonOutput = jsonLines.join('\n');
    const result = JSON.parse(jsonOutput);

    // Format the result for readable output
    const output = formatAnalysisResult(result, language);

    return {
      content: [
        {
          type: 'text',
          text: output,
        },
      ],
    };
  } catch (error) {
    throw new Error(`Analysis failed: ${error instanceof Error ? error.message : String(error)}`);
  } finally {
    // Clean up temporary file
    if (tmpFile) {
      try {
        await unlink(tmpFile);
      } catch {
        // Ignore cleanup errors
      }
    }
  }
}

/**
 * Get file extension for language
 */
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
  return extensions[language] || 'txt';
}

/**
 * Format analysis result for human-readable output
 */
function formatAnalysisResult(result: any, language: string): string {
  // CLI JSON format: { summary: {...}, files: [{vulnerabilities: [...]}] }
  const summary = result.summary || {};
  const files = result.files || [];
  const allVulns = files.flatMap((f: any) => f.vulnerabilities || []);

  const totalVulns = summary.totalVulnerabilities || allVulns.length;
  const score = totalVulns === 0 ? 100 : Math.max(0, 100 - (totalVulns * 5));

  let output = `# CodeSlick Security Analysis Report\n\n`;
  output += `**Language:** ${language}\n`;
  output += `**Security Score:** ${score}/100\n`;
  output += `**Total Vulnerabilities:** ${totalVulns}\n\n`;

  if (totalVulns === 0) {
    output += `[PASS] No security vulnerabilities detected.\n\n`;
    output += `This code passed all ${getCheckCount(language)} security checks.\n`;
    return output;
  }

  // Group by severity
  const critical = allVulns.filter((v: any) => v.severity === 'critical');
  const high = allVulns.filter((v: any) => v.severity === 'high');
  const medium = allVulns.filter((v: any) => v.severity === 'medium');
  const low = allVulns.filter((v: any) => v.severity === 'low');

  output += `## Vulnerability Summary\n\n`;
  if (critical.length > 0) output += `[CRITICAL]: ${critical.length}\n`;
  if (high.length > 0) output += `[HIGH]: ${high.length}\n`;
  if (medium.length > 0) output += `[MEDIUM]: ${medium.length}\n`;
  if (low.length > 0) output += `[LOW]: ${low.length}\n`;
  output += `\n---\n\n`;

  // Show top 10 vulnerabilities
  const topVulns = [...critical, ...high, ...medium, ...low].slice(0, 10);

  output += `## Top Vulnerabilities\n\n`;
  topVulns.forEach((vuln: any, index: number) => {
    output += `### ${index + 1}. ${vuln.message}\n\n`;
    output += `**Severity:** ${vuln.severity.toUpperCase()}\n`;
    if (vuln.cvssScore) output += `**CVSS Score:** ${vuln.cvssScore}/10\n`;
    if (vuln.owasp) output += `**OWASP:** ${vuln.owasp}\n`;
    if (vuln.cwe) output += `**CWE:** ${vuln.cwe}\n`;
    output += `\n**Recommendation:** ${vuln.suggestion}\n`;

    if (vuln.remediation) {
      output += `\n**Fix:**\n`;
      output += `\`\`\`${language}\n`;
      output += `// Before:\n${vuln.remediation.before}\n\n`;
      output += `// After:\n${vuln.remediation.after}\n`;
      output += `\`\`\`\n`;
      output += `${vuln.remediation.explanation}\n`;
    }

    output += `\n---\n\n`;
  });

  if (allVulns.length > 10) {
    output += `*... and ${allVulns.length - 10} more vulnerabilities*\n\n`;
  }

  return output;
}

/**
 * Get security check count by language
 */
function getCheckCount(language: string): number {
  const counts: Record<string, number> = {
    javascript: 36,   // 28 base + 8 MCP checks
    typescript: 64,   // 56 base + 8 MCP checks
    python: 51,       // 47 base + 4 MCP checks
    java: 32,
    go: 26,
    terraform: 22,
    kubernetes: 37,
  };
  return counts[language] || 0;
}

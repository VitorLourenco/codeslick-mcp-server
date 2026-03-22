/**
 * check_security_policy Tool (SR2-5)
 *
 * Reads and validates the .codeslick.yml policy file for a repository.
 * Returns active thresholds, suppressed checks, custom rules, and policy status.
 *
 * Design: self-contained — does not import from src/lib/ (tsconfig rootDir boundary).
 * Uses js-yaml for YAML parsing. Fail-open: absent or invalid config = defaults reported.
 */

import { readFileSync, existsSync } from 'fs';
import { join, resolve, dirname } from 'path';
import yaml from 'js-yaml';

// ─── Types (local subset of policy-engine types) ─────────────────────────────

interface ProhibitRule {
  pattern: string;
  message: string;
  severity?: string;
  in?: string[];
  id?: string;
}

interface RequireRule {
  in: string[];
  pattern: string;
  message: string;
  severity?: string;
  id?: string;
}

interface OverrideRule {
  rule: string;
  severity?: string;
  suppress?: boolean;
  in?: string[];
  reason?: string;
}

interface ThresholdConfig {
  block_pr_on?: string[];
  fail_cli_on?: string[];
  max_findings?: number;
}

interface PolicyConfig {
  version?: string;
  prohibit?: ProhibitRule[];
  require?: RequireRule[];
  overrides?: OverrideRule[];
  thresholds?: ThresholdConfig;
  exclude?: string[];
}

// ─── Tool definition ──────────────────────────────────────────────────────────

export const checkSecurityPolicyTool = {
  name: 'check_security_policy',
  description:
    'Check the .codeslick.yml security policy configured for a repository. Shows active enforcement thresholds, suppressed/remapped checks, custom prohibit/require rules, and whether the policy file is valid. Use this to understand what rules are in effect before scanning.',
  readOnlyHint: true,
  inputSchema: {
    type: 'object',
    properties: {
      policy_path: {
        type: 'string',
        description:
          'Directory to search for .codeslick.yml (walks up to git root). Defaults to current working directory.',
      },
    },
    required: [],
  },
};

// ─── Handler ─────────────────────────────────────────────────────────────────

export async function handleCheckSecurityPolicy(args: Record<string, unknown>) {
  const rawPath = typeof args?.policy_path === 'string' ? args.policy_path : undefined;
  const searchDir = rawPath ? resolve(rawPath) : process.cwd();

  const configPath = findConfigFile(searchDir);

  if (!configPath) {
    return respond(formatNoPolicy(searchDir));
  }

  let raw: string;
  try {
    raw = readFileSync(configPath, 'utf-8');
  } catch (err) {
    return respond(formatReadError(configPath, err));
  }

  let parsed: unknown;
  try {
    parsed = yaml.load(raw);
  } catch (err) {
    return respond(formatParseError(configPath, err));
  }

  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    return respond(formatInvalid(configPath, ['File is not a valid YAML object']));
  }

  const config = parsed as PolicyConfig;
  const errors = validateConfig(config);
  if (errors.length > 0) {
    return respond(formatInvalid(configPath, errors));
  }

  return respond(formatPolicy(configPath, config));
}

// ─── Config discovery ─────────────────────────────────────────────────────────

function findConfigFile(startDir: string): string | undefined {
  let dir = resolve(startDir);
  const root = dir.split('/').slice(0, 2).join('/') || '/'; // stop at fs root

  while (true) {
    const candidate = join(dir, '.codeslick.yml');
    if (existsSync(candidate)) return candidate;
    if (existsSync(join(dir, '.git')) || dir === root) break;
    const parent = dirname(dir);
    if (parent === dir) break; // filesystem root
    dir = parent;
  }
  return undefined;
}

// ─── Validation ───────────────────────────────────────────────────────────────

function validateConfig(config: PolicyConfig): string[] {
  const errors: string[] = [];

  if (config.version !== undefined && config.version !== '1') {
    errors.push(`Unsupported version "${config.version}" — only "1" is supported`);
  }

  if (config.prohibit !== undefined && !Array.isArray(config.prohibit)) {
    errors.push('"prohibit" must be an array');
  } else if (Array.isArray(config.prohibit)) {
    config.prohibit.forEach((r, i) => {
      if (!r.pattern) errors.push(`prohibit[${i}]: "pattern" is required`);
      if (!r.message) errors.push(`prohibit[${i}]: "message" is required`);
      if (r.pattern) {
        try { new RegExp(r.pattern); } catch { errors.push(`prohibit[${i}]: invalid regex "${r.pattern}"`); }
      }
    });
  }

  if (config.require !== undefined && !Array.isArray(config.require)) {
    errors.push('"require" must be an array');
  } else if (Array.isArray(config.require)) {
    config.require.forEach((r, i) => {
      if (!r.pattern) errors.push(`require[${i}]: "pattern" is required`);
      if (!r.message) errors.push(`require[${i}]: "message" is required`);
      if (!Array.isArray(r.in) || r.in.length === 0) errors.push(`require[${i}]: "in" must be a non-empty array`);
    });
  }

  if (config.overrides !== undefined && !Array.isArray(config.overrides)) {
    errors.push('"overrides" must be an array');
  }

  return errors;
}

// ─── Formatters ───────────────────────────────────────────────────────────────

function formatNoPolicy(searchDir: string): string {
  return [
    '# CodeSlick Security Policy',
    '',
    `No .codeslick.yml found (searched from ${searchDir} up to git root).`,
    '',
    '**Status:** Using global defaults',
    '',
    '## Default Thresholds',
    '- Fail CLI on: critical',
    '- Block PR on: critical, high',
    '- Max findings: unlimited',
    '',
    'To create a policy file: https://codeslick.dev/docs/directives',
  ].join('\n');
}

function formatReadError(configPath: string, err: unknown): string {
  const msg = err instanceof Error ? err.message : String(err);
  return [
    '# CodeSlick Security Policy',
    '',
    `**Policy file:** ${configPath}`,
    `**Status:** UNREADABLE — using global defaults`,
    '',
    `Error: ${msg}`,
  ].join('\n');
}

function formatParseError(configPath: string, err: unknown): string {
  const msg = err instanceof Error ? err.message : String(err);
  return [
    '# CodeSlick Security Policy',
    '',
    `**Policy file:** ${configPath}`,
    '**Status:** INVALID YAML — policy ignored, using global defaults',
    '',
    `Parse error: ${msg}`,
    '',
    'Fix the YAML syntax and re-run. Scan behavior is unaffected while the policy file is invalid.',
  ].join('\n');
}

function formatInvalid(configPath: string, errors: string[]): string {
  return [
    '# CodeSlick Security Policy',
    '',
    `**Policy file:** ${configPath}`,
    '**Status:** INVALID — policy ignored, using global defaults',
    '',
    '**Validation errors:**',
    ...errors.map(e => `- ${e}`),
    '',
    'Fix the errors above and re-run. Scan behavior is unaffected while the policy file is invalid.',
  ].join('\n');
}

function formatPolicy(configPath: string, config: PolicyConfig): string {
  const thresholds = config.thresholds ?? {};
  const failCli = thresholds.fail_cli_on?.join(', ') ?? 'critical (default)';
  const blockPr = thresholds.block_pr_on?.join(', ') ?? 'critical, high (default)';
  const maxFindings = thresholds.max_findings ?? 0;

  const prohibitCount = config.prohibit?.length ?? 0;
  const requireCount = config.require?.length ?? 0;
  const overrideCount = config.overrides?.length ?? 0;
  const suppressedCount = config.overrides?.filter(o => o.suppress).length ?? 0;
  const excludeCount = config.exclude?.length ?? 0;

  const lines: string[] = [
    '# CodeSlick Security Policy',
    '',
    `**Policy file:** ${configPath}`,
    '**Status:** VALID',
    '',
    '## Thresholds',
    `- Fail CLI (pre-commit) on: ${failCli}`,
    `- Block PR on: ${blockPr}`,
    `- Max findings: ${maxFindings === 0 ? 'unlimited' : maxFindings}`,
  ];

  if (overrideCount > 0) {
    lines.push('', `## Check Overrides (${overrideCount})`);
    for (const o of config.overrides!) {
      if (o.suppress) {
        lines.push(`- \`${o.rule}\`: suppressed${o.reason ? ` — "${o.reason}"` : ''}`);
      } else if (o.severity) {
        lines.push(`- \`${o.rule}\`: severity remapped to ${o.severity.toUpperCase()}${o.in ? ` (scoped to ${o.in.join(', ')})` : ''}`);
      }
    }
  }

  if (prohibitCount > 0 || requireCount > 0) {
    lines.push('', `## Custom Rules`);
    if (prohibitCount > 0) {
      lines.push(`- Prohibit rules: ${prohibitCount}`);
      for (const r of config.prohibit!) {
        const scope = r.in ? ` (in: ${r.in.join(', ')})` : '';
        lines.push(`  - \`${r.id ?? r.pattern}\`: ${r.message}${scope} [${(r.severity ?? 'high').toUpperCase()}]`);
      }
    }
    if (requireCount > 0) {
      lines.push(`- Require rules: ${requireCount}`);
      for (const r of config.require!) {
        lines.push(`  - \`${r.id ?? r.pattern}\`: ${r.message} (in: ${r.in.join(', ')}) [${(r.severity ?? 'high').toUpperCase()}]`);
      }
    }
  }

  if (excludeCount > 0) {
    lines.push('', `## Excluded Paths (${excludeCount})`);
    for (const e of config.exclude!) {
      lines.push(`- ${e}`);
    }
  }

  lines.push('', '## Summary');
  lines.push(`- ${suppressedCount} check(s) suppressed, ${overrideCount - suppressedCount} severity remapped`);
  lines.push(`- ${prohibitCount} custom prohibit rule(s), ${requireCount} custom require rule(s)`);
  lines.push(`- Policy applied to: CLI pre-commit, GitHub App PR analysis, MCP Server`);

  return lines.join('\n');
}

// ─── Helpers ─────────────────────────────────────────────────────────────────

function respond(text: string) {
  return { content: [{ type: 'text', text }] };
}

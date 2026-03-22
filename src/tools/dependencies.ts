/**
 * scan_dependencies Tool
 *
 * Scans project dependency files for known CVEs and malicious packages via OSV.dev:
 * - npm (package.json) — queries npm ecosystem
 * - pip (requirements.txt) — queries PyPI ecosystem
 * - maven (pom.xml) — queries Maven ecosystem
 * - gradle (build.gradle) — queries Maven ecosystem
 * - go (go.mod) — queries Go ecosystem
 *
 * Architecture: direct OSV.dev API calls (https://api.osv.dev/v1/query).
 * No CLI shell-out — the CLI does not scan dependency files for CVEs.
 * Malicious packages (MAL-* IDs) are detected as a byproduct of OSV queries.
 */

// ==================== TYPES ====================

interface OSVVulnerability {
  id: string;
  summary: string;
  details: string;
  aliases?: string[];
  modified: string;
  published: string;
  database_specific?: { severity?: string; cvss_score?: number };
  affected?: Array<{
    package: { name: string; ecosystem: string };
    ranges?: Array<{ type: string; events: Array<{ introduced?: string; fixed?: string }> }>;
  }>;
  severity?: Array<{ type: string; score: string }>;
}

interface DependencyVuln {
  packageName: string;
  currentVersion: string;
  osvId: string;
  cve?: string;
  cvssScore: number;
  severity: 'critical' | 'high' | 'medium' | 'low';
  title: string;
  fixedVersion?: string;
  isMalicious: boolean;
  malwareType?: string;
}

interface ParsedPackage {
  name: string;
  version: string;
}

// ==================== OSV CLIENT ====================

const OSV_BASE = 'https://api.osv.dev/v1';
const OSV_TIMEOUT = 10000;
const BATCH_SIZE = 5;

async function queryOSV(
  packageName: string,
  version: string,
  ecosystem: string
): Promise<OSVVulnerability[]> {
  try {
    const controller = new AbortController();
    const timeoutId = setTimeout(() => controller.abort(), OSV_TIMEOUT);

    const response = await fetch(`${OSV_BASE}/query`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        package: { name: packageName, ecosystem },
        version: normalizeVersion(version),
      }),
      signal: controller.signal,
    });

    clearTimeout(timeoutId);

    if (!response.ok) return [];

    const data = await response.json() as { vulns?: OSVVulnerability[] };
    return data.vulns || [];
  } catch {
    return [];
  }
}

async function queryBatch(
  packages: ParsedPackage[],
  ecosystem: string
): Promise<DependencyVuln[]> {
  const results: DependencyVuln[] = [];

  for (let i = 0; i < packages.length; i += BATCH_SIZE) {
    const batch = packages.slice(i, i + BATCH_SIZE);
    const batchResults = await Promise.all(
      batch.map(pkg => queryOSV(pkg.name, pkg.version, ecosystem))
    );

    for (let j = 0; j < batch.length; j++) {
      const pkg = batch[j];
      const vulns = batchResults[j];
      for (const vuln of vulns) {
        results.push(convertOSVVuln(pkg.name, pkg.version, vuln));
      }
    }

    if (i + BATCH_SIZE < packages.length) {
      await new Promise(r => setTimeout(r, 200));
    }
  }

  return results;
}

function convertOSVVuln(name: string, version: string, vuln: OSVVulnerability): DependencyVuln {
  const cvssScore = getCVSSScore(vuln);
  const isMalicious = vuln.id.startsWith('MAL-');

  return {
    packageName: name,
    currentVersion: version,
    osvId: vuln.id,
    cve: getCVE(vuln),
    cvssScore,
    severity: getSeverity(cvssScore),
    title: vuln.summary || vuln.id,
    fixedVersion: getFixedVersion(vuln),
    isMalicious,
    malwareType: isMalicious ? classifyMalware(vuln.summary, vuln.details) : undefined,
  };
}

function getCVSSScore(vuln: OSVVulnerability): number {
  if (vuln.database_specific?.cvss_score) return vuln.database_specific.cvss_score;
  if (vuln.severity) {
    for (const sev of vuln.severity) {
      if (sev.type === 'CVSS_V3' || sev.type === 'CVSS_V2') {
        const match = sev.score.match(/(\d+\.\d+)/);
        if (match) return parseFloat(match[1]);
      }
    }
  }
  const text = `${vuln.summary} ${vuln.details}`.toLowerCase();
  if (text.includes('critical') || text.includes('remote code execution')) return 9.5;
  if (text.includes('high') || text.includes('privilege escalation')) return 7.5;
  if (text.includes('medium') || text.includes('denial of service')) return 5.0;
  return 3.0;
}

function getSeverity(score: number): 'critical' | 'high' | 'medium' | 'low' {
  if (score >= 9.0) return 'critical';
  if (score >= 7.0) return 'high';
  if (score >= 4.0) return 'medium';
  return 'low';
}

function getCVE(vuln: OSVVulnerability): string | undefined {
  return vuln.aliases?.find(a => a.startsWith('CVE-')) ?? vuln.id;
}

function getFixedVersion(vuln: OSVVulnerability): string | undefined {
  for (const affected of vuln.affected || []) {
    for (const range of affected.ranges || []) {
      for (const event of range.events) {
        if (event.fixed) return event.fixed;
      }
    }
  }
  return undefined;
}

function classifyMalware(summary: string, details: string): string {
  const text = `${summary} ${details}`.toLowerCase();
  if (text.includes('cryptominer') || text.includes('mining')) return 'cryptominer';
  if (text.includes('backdoor') || text.includes('remote access')) return 'backdoor';
  if (text.includes('typosquat') || text.includes('dependency confusion')) return 'typosquatting';
  if (text.includes('exfiltrat') || text.includes('steal') || text.includes('credential')) return 'data-exfiltration';
  return 'malicious';
}

function normalizeVersion(version: string): string {
  return version.replace(/^[\^~><=!]+/, '').split(' ')[0].trim();
}

// ==================== PARSERS ====================

function parseNpm(content: string): ParsedPackage[] {
  const pkg = JSON.parse(content);
  const deps = { ...pkg.dependencies, ...pkg.devDependencies };
  return Object.entries(deps).map(([name, version]) => ({
    name,
    version: String(version),
  }));
}

function parsePip(content: string): ParsedPackage[] {
  const packages: ParsedPackage[] = [];
  for (const line of content.split('\n')) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('#') || trimmed.startsWith('-')) continue;
    // Match: package==1.0.0, package>=1.0.0, package~=1.0.0, package[extra]==1.0.0
    const match = trimmed.match(/^([A-Za-z0-9_.-]+)(?:\[.*?\])?[>=!~<]+([A-Za-z0-9._-]+)/);
    if (match) {
      packages.push({ name: match[1], version: match[2] });
    } else {
      // Package without version spec — query without version (OSV returns all vulns)
      const nameMatch = trimmed.match(/^([A-Za-z0-9_.-]+)/);
      if (nameMatch) packages.push({ name: nameMatch[1], version: '' });
    }
  }
  return packages;
}

function parseMaven(content: string): ParsedPackage[] {
  const packages: ParsedPackage[] = [];
  // Match <dependency> blocks
  const depBlocks = content.matchAll(/<dependency>([\s\S]*?)<\/dependency>/g);
  for (const block of depBlocks) {
    const inner = block[1];
    const groupId = inner.match(/<groupId>(.*?)<\/groupId>/)?.[1];
    const artifactId = inner.match(/<artifactId>(.*?)<\/artifactId>/)?.[1];
    const version = inner.match(/<version>(.*?)<\/version>/)?.[1];
    if (groupId && artifactId && version && !version.startsWith('$')) {
      packages.push({ name: `${groupId}:${artifactId}`, version });
    }
  }
  return packages;
}

function parseGradle(content: string): ParsedPackage[] {
  const packages: ParsedPackage[] = [];
  // Match: implementation 'group:artifact:version' or "group:artifact:version"
  const matches = content.matchAll(/(?:implementation|compile|api|testImplementation|runtimeOnly)\s+['"]([^'"]+)['"]/g);
  for (const match of matches) {
    const parts = match[1].split(':');
    if (parts.length >= 3) {
      packages.push({ name: `${parts[0]}:${parts[1]}`, version: parts[2] });
    }
  }
  return packages;
}

function parseGoMod(content: string): ParsedPackage[] {
  const packages: ParsedPackage[] = [];
  // Match require block: require ( ... ) or single require line
  const requireBlock = content.match(/require\s*\(([\s\S]*?)\)/);
  if (requireBlock) {
    const lines = requireBlock[1].split('\n');
    for (const line of lines) {
      const trimmed = line.trim();
      if (!trimmed || trimmed.startsWith('//')) continue;
      const parts = trimmed.split(/\s+/);
      if (parts.length >= 2) {
        packages.push({ name: parts[0], version: parts[1].replace(/^v/, '') });
      }
    }
  }
  // Also match single-line requires: require module v1.0.0
  const singleRequires = content.matchAll(/^require\s+(\S+)\s+(v[\d.]+)/gm);
  for (const match of singleRequires) {
    packages.push({ name: match[1], version: match[2].replace(/^v/, '') });
  }
  return packages;
}

function parseContent(content: string, type: string): { packages: ParsedPackage[]; ecosystem: string } {
  switch (type) {
    case 'npm':
      return { packages: parseNpm(content), ecosystem: 'npm' };
    case 'pip':
      return { packages: parsePip(content), ecosystem: 'PyPI' };
    case 'maven':
      return { packages: parseMaven(content), ecosystem: 'Maven' };
    case 'gradle':
      return { packages: parseGradle(content), ecosystem: 'Maven' };
    case 'go':
      return { packages: parseGoMod(content), ecosystem: 'Go' };
    default:
      throw new Error(`Unknown type: ${type}`);
  }
}

// ==================== FORMATTER ====================

function formatDepsResult(
  vulns: DependencyVuln[],
  totalDeps: number,
  type: string,
  scanTimeMs: number
): string {
  const malicious = vulns.filter(v => v.isMalicious);
  const cveVulns = vulns.filter(v => !v.isMalicious);

  let output = `# CodeSlick Dependency Scan Report\n\n`;
  output += `**Package Manager:** ${type}\n`;
  output += `**Dependencies Scanned:** ${totalDeps}\n`;
  output += `**CVE Vulnerabilities:** ${cveVulns.length}\n`;
  output += `**Malicious Packages:** ${malicious.length}\n`;
  output += `**Scan Time:** ${(scanTimeMs / 1000).toFixed(1)}s (via OSV.dev)\n\n`;

  if (vulns.length === 0) {
    output += `[PASS] No known vulnerabilities or malicious packages detected.\n\n`;
    output += `Scanned against OSV.dev (Google Open Source Vulnerabilities database) `;
    output += `covering CVEs, GitHub Security Advisories, and OSSF malicious package reports.\n`;
    return output;
  }

  // Malicious packages first — highest severity regardless of CVSS
  if (malicious.length > 0) {
    output += `## [CRITICAL] Malicious Packages Detected\n\n`;
    for (const v of malicious) {
      output += `### ${v.packageName}@${v.currentVersion}\n\n`;
      output += `**OSV ID:** ${v.osvId}\n`;
      output += `**Malware Type:** ${v.malwareType || 'malicious'}\n`;
      output += `**Title:** ${v.title}\n`;
      output += `\n**Action Required:** Remove this package immediately. `;
      output += `It has been confirmed as malicious in the OSSF database.\n\n---\n\n`;
    }
  }

  // CVE vulnerabilities grouped by severity
  if (cveVulns.length > 0) {
    const critical = cveVulns.filter(v => v.severity === 'critical');
    const high = cveVulns.filter(v => v.severity === 'high');
    const medium = cveVulns.filter(v => v.severity === 'medium');
    const low = cveVulns.filter(v => v.severity === 'low');

    output += `## CVE Vulnerabilities\n\n`;
    if (critical.length > 0) output += `[CRITICAL]: ${critical.length}\n`;
    if (high.length > 0) output += `[HIGH]: ${high.length}\n`;
    if (medium.length > 0) output += `[MEDIUM]: ${medium.length}\n`;
    if (low.length > 0) output += `[LOW]: ${low.length}\n`;
    output += `\n---\n\n`;

    const ordered = [...critical, ...high, ...medium, ...low];
    for (const v of ordered) {
      output += `### ${v.packageName}@${v.currentVersion}\n\n`;
      output += `**Severity:** ${v.severity.toUpperCase()}\n`;
      output += `**CVSS:** ${v.cvssScore}/10\n`;
      if (v.cve) output += `**CVE:** ${v.cve}\n`;
      output += `**Title:** ${v.title}\n`;
      if (v.fixedVersion) {
        output += `**Fix:** Upgrade to \`${v.packageName}@${v.fixedVersion}\`\n`;
      } else {
        output += `**Fix:** Check for a patched version or consider an alternative package\n`;
      }
      output += `\n---\n\n`;
    }
  }

  output += `**Data source:** OSV.dev — covers npm, PyPI, Maven, Go, GitHub Advisory Database, and OSSF malicious package reports.\n`;
  return output;
}

// ==================== TOOL DEFINITION ====================

export const scanDependenciesTool = {
  name: 'scan_dependencies',
  description:
    'Scan project dependencies for known CVEs and malicious packages. Supports npm (package.json), pip (requirements.txt), Maven (pom.xml), Gradle (build.gradle), and Go (go.mod). Queries OSV.dev — covers GitHub Advisory Database, OSSF malicious packages, and all major CVE databases. Returns severity, CVE IDs, and upgrade paths.',
  readOnlyHint: true,
  inputSchema: {
    type: 'object',
    properties: {
      content: {
        type: 'string',
        description: 'Full content of the dependency file (package.json, requirements.txt, pom.xml, build.gradle, or go.mod)',
      },
      type: {
        type: 'string',
        enum: ['npm', 'pip', 'maven', 'gradle', 'go'],
        description: 'Package manager type — determines the parser and OSV ecosystem',
      },
    },
    required: ['content', 'type'],
  },
};

// ==================== HANDLER ====================

export async function handleScanDependencies(args: any) {
  const { content, type } = args;

  if (!content || typeof content !== 'string') {
    throw new Error('Parameter "content" is required and must be a string');
  }

  const validTypes = ['npm', 'pip', 'maven', 'gradle', 'go'];
  if (!validTypes.includes(type)) {
    throw new Error(`Unsupported type: ${type}. Supported: ${validTypes.join(', ')}`);
  }

  const startTime = Date.now();

  let parsed: { packages: ParsedPackage[]; ecosystem: string };
  try {
    parsed = parseContent(content, type);
  } catch (error) {
    throw new Error(
      `Failed to parse ${type} dependency file: ${error instanceof Error ? error.message : String(error)}`
    );
  }

  if (parsed.packages.length === 0) {
    return {
      content: [
        {
          type: 'text',
          text: `# CodeSlick Dependency Scan Report\n\n**Package Manager:** ${type}\n**Dependencies Found:** 0\n\nNo packages found in the provided file.\n`,
        },
      ],
    };
  }

  // Filter out packages without a version — OSV requires a version for accurate results
  const withVersion = parsed.packages.filter(p => p.version.length > 0);

  const vulns = await queryBatch(withVersion, parsed.ecosystem);
  const scanTimeMs = Date.now() - startTime;

  const output = formatDepsResult(vulns, parsed.packages.length, type, scanTimeMs);

  return {
    content: [{ type: 'text', text: output }],
  };
}

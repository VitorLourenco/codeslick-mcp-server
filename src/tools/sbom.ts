/**
 * generate_sbom Tool
 *
 * Generates Software Bill of Materials (SBOM) in industry-standard formats:
 * - SPDX 2.3 (Linux Foundation standard)
 * - CycloneDX 1.4 (OWASP standard)
 *
 * Architecture: pure in-process generation — parses the dependency manifest,
 * builds the SPDX/CycloneDX JSON structures inline. No CLI shell-out, no network.
 * Same parsers as scan_dependencies (npm/pip/maven/gradle/go).
 */

import { randomUUID } from 'node:crypto';

const MCP_VERSION = '1.4.0';

// ==================== TYPES ====================

interface ParsedPackage {
  name: string;
  version: string;
  purl: string;
}

// ==================== PARSERS ====================

function normalizeVersion(version: string): string {
  return version.replace(/^[\^~><=!]+/, '').split(' ')[0].trim();
}

function parseNpm(content: string): ParsedPackage[] {
  const pkg = JSON.parse(content);
  const deps = { ...pkg.dependencies, ...pkg.devDependencies };
  return Object.entries(deps).map(([name, raw]) => {
    const version = normalizeVersion(String(raw));
    const encoded = name.startsWith('@') ? name.replace('@', '%40') : name;
    return { name, version, purl: `pkg:npm/${encoded}@${version}` };
  });
}

function parsePip(content: string): ParsedPackage[] {
  const packages: ParsedPackage[] = [];
  for (const line of content.split('\n')) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('#') || trimmed.startsWith('-')) continue;
    const match = trimmed.match(/^([A-Za-z0-9_.-]+)(?:\[.*?\])?[>=!~<]+([A-Za-z0-9._-]+)/);
    if (match) {
      const [, name, version] = match;
      packages.push({ name, version, purl: `pkg:pypi/${name.toLowerCase()}@${version}` });
    }
  }
  return packages;
}

function parseMaven(content: string): ParsedPackage[] {
  const packages: ParsedPackage[] = [];
  for (const block of content.matchAll(/<dependency>([\s\S]*?)<\/dependency>/g)) {
    const inner = block[1];
    const groupId = inner.match(/<groupId>(.*?)<\/groupId>/)?.[1];
    const artifactId = inner.match(/<artifactId>(.*?)<\/artifactId>/)?.[1];
    const version = inner.match(/<version>(.*?)<\/version>/)?.[1];
    if (groupId && artifactId && version && !version.startsWith('$')) {
      packages.push({
        name: `${groupId}:${artifactId}`,
        version,
        purl: `pkg:maven/${groupId}/${artifactId}@${version}`,
      });
    }
  }
  return packages;
}

function parseGradle(content: string): ParsedPackage[] {
  const packages: ParsedPackage[] = [];
  for (const match of content.matchAll(/(?:implementation|compile|api|testImplementation|runtimeOnly)\s+['"]([^'"]+)['"]/g)) {
    const parts = match[1].split(':');
    if (parts.length >= 3) {
      packages.push({
        name: `${parts[0]}:${parts[1]}`,
        version: parts[2],
        purl: `pkg:maven/${parts[0]}/${parts[1]}@${parts[2]}`,
      });
    }
  }
  return packages;
}

function parseGoMod(content: string): ParsedPackage[] {
  const packages: ParsedPackage[] = [];
  const block = content.match(/require\s*\(([\s\S]*?)\)/);
  if (block) {
    for (const line of block[1].split('\n')) {
      const trimmed = line.trim();
      if (!trimmed || trimmed.startsWith('//')) continue;
      const parts = trimmed.split(/\s+/);
      if (parts.length >= 2) {
        const version = parts[1].replace(/^v/, '');
        packages.push({ name: parts[0], version, purl: `pkg:golang/${parts[0]}@${version}` });
      }
    }
  }
  for (const match of content.matchAll(/^require\s+(\S+)\s+(v[\d.]+)/gm)) {
    const version = match[2].replace(/^v/, '');
    packages.push({ name: match[1], version, purl: `pkg:golang/${match[1]}@${version}` });
  }
  return packages;
}

function parse(content: string, type: string): { packages: ParsedPackage[]; projectMeta: { name: string; version: string } } {
  let projectMeta = { name: 'project', version: '1.0.0' };

  if (type === 'npm') {
    const pkg = JSON.parse(content);
    projectMeta = { name: pkg.name || 'project', version: pkg.version || '1.0.0' };
    return { packages: parseNpm(content), projectMeta };
  }
  if (type === 'pip') return { packages: parsePip(content), projectMeta };
  if (type === 'maven') return { packages: parseMaven(content), projectMeta };
  if (type === 'gradle') return { packages: parseGradle(content), projectMeta };
  if (type === 'go') {
    const modName = content.match(/^module\s+(\S+)/m)?.[1];
    if (modName) projectMeta = { name: modName, version: '1.0.0' };
    return { packages: parseGoMod(content), projectMeta };
  }
  throw new Error(`Unknown type: ${type}`);
}

// ==================== SPDX 2.3 GENERATOR ====================

function generateSPDX(
  packages: ParsedPackage[],
  projectName: string,
  projectVersion: string,
  timestamp: string
): object {
  const spdxPackages = packages.map((pkg, i) => ({
    SPDXID: `SPDXRef-Package-${i + 1}`,
    name: pkg.name,
    versionInfo: pkg.version,
    downloadLocation: 'NOASSERTION',
    filesAnalyzed: false,
    licenseConcluded: 'NOASSERTION',
    licenseDeclared: 'NOASSERTION',
    copyrightText: 'NOASSERTION',
    externalRefs: [
      {
        referenceCategory: 'PACKAGE-MANAGER',
        referenceType: 'purl',
        referenceLocator: pkg.purl,
      },
    ],
  }));

  const relationships = [
    {
      spdxElementId: 'SPDXRef-DOCUMENT',
      relationshipType: 'DESCRIBES',
      relatedSpdxElement: 'SPDXRef-RootPackage',
    },
    ...packages.map((_, i) => ({
      spdxElementId: 'SPDXRef-RootPackage',
      relationshipType: 'DEPENDS_ON',
      relatedSpdxElement: `SPDXRef-Package-${i + 1}`,
    })),
  ];

  return {
    spdxVersion: 'SPDX-2.3',
    dataLicense: 'CC0-1.0',
    SPDXID: 'SPDXRef-DOCUMENT',
    name: `${projectName}-${projectVersion}`,
    documentNamespace: `https://codeslick.dev/sbom/${projectName}-${projectVersion}-${Date.now()}`,
    creationInfo: {
      created: timestamp,
      creators: [`Tool: codeslick-mcp-server-${MCP_VERSION}`],
      licenseListVersion: '3.21',
    },
    packages: [
      {
        SPDXID: 'SPDXRef-RootPackage',
        name: projectName,
        versionInfo: projectVersion,
        downloadLocation: 'NOASSERTION',
        filesAnalyzed: false,
        licenseConcluded: 'NOASSERTION',
        licenseDeclared: 'NOASSERTION',
        copyrightText: 'NOASSERTION',
      },
      ...spdxPackages,
    ],
    relationships,
  };
}

// ==================== CYCLONEDX 1.4 GENERATOR ====================

function generateCycloneDX(
  packages: ParsedPackage[],
  projectName: string,
  projectVersion: string,
  timestamp: string
): object {
  const components = packages.map((pkg) => ({
    'bom-ref': pkg.purl,
    type: 'library',
    name: pkg.name,
    version: pkg.version,
    purl: pkg.purl,
  }));

  return {
    bomFormat: 'CycloneDX',
    specVersion: '1.4',
    serialNumber: `urn:uuid:${randomUUID()}`,
    version: 1,
    metadata: {
      timestamp,
      tools: [
        {
          vendor: 'CodeSlick',
          name: 'codeslick-mcp-server',
          version: MCP_VERSION,
        },
      ],
      component: {
        'bom-ref': `pkg:generic/${projectName}@${projectVersion}`,
        type: 'application',
        name: projectName,
        version: projectVersion,
      },
    },
    components,
    dependencies: [
      {
        ref: `pkg:generic/${projectName}@${projectVersion}`,
        dependsOn: packages.map((p) => p.purl),
      },
    ],
  };
}

// ==================== FORMATTER ====================

function formatSBOMResult(
  packages: ParsedPackage[],
  projectName: string,
  projectVersion: string,
  type: string,
  format: string,
  spdxDoc: object | null,
  cdxDoc: object | null
): string {
  let output = `# CodeSlick SBOM Report\n\n`;
  output += `**Project:** ${projectName}@${projectVersion}\n`;
  output += `**Package Manager:** ${type}\n`;
  output += `**Components:** ${packages.length}\n`;
  output += `**Format(s):** ${format === 'both' ? 'SPDX 2.3 + CycloneDX 1.4' : format === 'spdx' ? 'SPDX 2.3' : 'CycloneDX 1.4'}\n\n`;

  if (packages.length === 0) {
    output += `No packages found in the provided file.\n`;
    return output;
  }

  // Component list
  output += `## Components\n\n`;
  output += `| Package | Version | PURL |\n`;
  output += `|---------|---------|------|\n`;
  for (const pkg of packages) {
    output += `| \`${pkg.name}\` | ${pkg.version} | \`${pkg.purl}\` |\n`;
  }
  output += `\n`;

  if (spdxDoc) {
    output += `## SPDX 2.3\n\n`;
    output += `\`\`\`json\n`;
    output += JSON.stringify(spdxDoc, null, 2);
    output += `\n\`\`\`\n\n`;
  }

  if (cdxDoc) {
    output += `## CycloneDX 1.4\n\n`;
    output += `\`\`\`json\n`;
    output += JSON.stringify(cdxDoc, null, 2);
    output += `\n\`\`\`\n\n`;
  }

  output += `**Generated by** codeslick-mcp-server@${MCP_VERSION} — `;
  output += `compatible with GitHub Dependency Submission API, NTIA SBOM minimum elements, and EU CRA requirements.\n`;

  return output;
}

// ==================== TOOL DEFINITION ====================

export const generateSBOMTool = {
  name: 'generate_sbom',
  description:
    'Generate Software Bill of Materials (SBOM) from dependency files. Supports SPDX 2.3 (Linux Foundation) and CycloneDX 1.4 (OWASP) formats. Parses npm (package.json), pip (requirements.txt), Maven (pom.xml), Gradle (build.gradle), and Go (go.mod). Output includes component table and complete JSON documents ready for upload to GitHub, NTIA, or EU CRA compliance tools.',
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
        description: 'Package manager type',
      },
      format: {
        type: 'string',
        enum: ['spdx', 'cyclonedx', 'both'],
        description: 'Output format — spdx (SPDX 2.3), cyclonedx (CycloneDX 1.4), or both (default)',
        default: 'both',
      },
      projectName: {
        type: 'string',
        description: 'Project name for SBOM metadata (auto-detected from package.json/go.mod if not provided)',
      },
      projectVersion: {
        type: 'string',
        description: 'Project version for SBOM metadata (auto-detected from package.json if not provided)',
      },
    },
    required: ['content', 'type'],
  },
};

// ==================== HANDLER ====================

export async function handleGenerateSBOM(args: any) {
  const {
    content,
    type,
    format = 'both',
    projectName: nameOverride,
    projectVersion: versionOverride,
  } = args;

  if (!content || typeof content !== 'string') {
    throw new Error('Parameter "content" is required and must be a string');
  }

  const validTypes = ['npm', 'pip', 'maven', 'gradle', 'go'];
  if (!validTypes.includes(type)) {
    throw new Error(`Unsupported type: ${type}. Supported: ${validTypes.join(', ')}`);
  }

  const validFormats = ['spdx', 'cyclonedx', 'both'];
  if (!validFormats.includes(format)) {
    throw new Error(`Unsupported format: ${format}. Supported: ${validFormats.join(', ')}`);
  }

  let parsed: { packages: ParsedPackage[]; projectMeta: { name: string; version: string } };
  try {
    parsed = parse(content, type);
  } catch (error) {
    throw new Error(
      `Failed to parse ${type} dependency file: ${error instanceof Error ? error.message : String(error)}`
    );
  }

  const projectName = nameOverride || parsed.projectMeta.name;
  const projectVersion = versionOverride || parsed.projectMeta.version;
  const timestamp = new Date().toISOString();
  const { packages } = parsed;

  const spdxDoc = (format === 'spdx' || format === 'both')
    ? generateSPDX(packages, projectName, projectVersion, timestamp)
    : null;

  const cdxDoc = (format === 'cyclonedx' || format === 'both')
    ? generateCycloneDX(packages, projectName, projectVersion, timestamp)
    : null;

  const output = formatSBOMResult(packages, projectName, projectVersion, type, format, spdxDoc, cdxDoc);

  return {
    content: [{ type: 'text', text: output }],
  };
}

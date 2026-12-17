/**
 * CycloneDX 1.5 and SPDX 2.3 SBOM generator.
 *
 * Reads `package.json` and `package-lock.json` (lockfileVersion 2 and 3) and
 * emits machine-readable Software Bills of Materials with npm Package URLs,
 * licenses, integrity digests, and dependency relationships. No external SBOM
 * CLI tools are required.
 */
import { readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { randomUUID } from 'node:crypto';

export type SbomFormat = 'cyclonedx' | 'spdx';

export interface SbomComponent {
  name: string;
  version: string;
  purl: string;
  license: string | null;
  /** Raw SRI-style integrity string from the lockfile, e.g. `sha512-...`. */
  integrity: string | null;
  /** SHA-512 digest as lowercase hex, when available. */
  sha512Hex: string | null;
  resolved: string | null;
  registry: string | null;
  dev: boolean;
  dependencies: string[];
  path: string;
}

export interface SbomFinding {
  rule: string;
  severity: 'warning' | 'error';
  message: string;
  component?: string;
  suggestion?: string;
}

export interface SbomPackageManifest {
  name: string;
  version: string;
  dependencies: Record<string, string>;
  devDependencies: Record<string, string>;
}

export interface SbomGeneratorOptions {
  rootDir?: string;
  now?: () => Date;
}

export interface SbomDocument {
  format: SbomFormat;
  bom: Record<string, unknown>;
  components: SbomComponent[];
  findings: SbomFinding[];
}

export const SBOM_RULES = {
  missingIntegrity: 'supply-chain/sbom-missing-integrity',
  unpinnedVersion: 'supply-chain/sbom-unpinned-version',
  nonOfficialRegistry: 'supply-chain/sbom-non-official-registry',
  missingManifest: 'supply-chain/sbom-manifest-missing',
} as const;

const TOOL_NAME = 'stellar-toml-lint';
const TOOL_VERSION = '0.1.0';
const OFFICIAL_REGISTRY = 'registry.npmjs.org';

/** Encodes an npm package name and version as a Package URL. */
export function buildPurl(name: string, version: string): string {
  let encodedName: string;
  if (name.startsWith('@')) {
    const slash = name.indexOf('/');
    const scope = slash === -1 ? name.slice(1) : name.slice(1, slash);
    const pkg = slash === -1 ? '' : name.slice(slash + 1);
    encodedName = `%40${encodeURIComponent(scope)}/${encodeURIComponent(pkg)}`;
  } else {
    encodedName = encodeURIComponent(name);
  }
  return `pkg:npm/${encodedName}@${encodeURIComponent(version)}`;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function readJson(path: string, label: string): unknown {
  let text: string;
  try {
    text = readFileSync(path, 'utf8');
  } catch (error) {
    const detail = error instanceof Error ? error.message : String(error);
    throw new Error(`Could not read ${label} at ${path}: ${detail}`);
  }
  try {
    return JSON.parse(text) as unknown;
  } catch (error) {
    const detail = error instanceof Error ? error.message : String(error);
    throw new Error(`Could not parse ${label} at ${path}: ${detail}`);
  }
}

function licenseFrom(value: unknown): string | null {
  if (typeof value === 'string' && value.trim() !== '') return value.trim();
  if (isRecord(value) && typeof value.type === 'string') return value.type;
  return null;
}

function sha512HexFromIntegrity(integrity: string | null): string | null {
  if (integrity === null) return null;
  const token = integrity
    .split(/\s+/)
    .find((part) => part.startsWith('sha512-'));
  if (token === undefined) return null;
  const base64 = token.slice('sha512-'.length);
  if (base64 === '') return null;
  try {
    return Buffer.from(base64, 'base64').toString('hex');
  } catch {
    return null;
  }
}

function nameFromPath(path: string): string {
  const marker = 'node_modules/';
  const index = path.lastIndexOf(marker);
  return index === -1 ? path : path.slice(index + marker.length);
}

function hostOf(resolved: string | null): string | null {
  if (resolved === null) return null;
  try {
    return new URL(resolved).hostname.toLowerCase();
  } catch {
    return null;
  }
}

function stringDependencies(value: unknown): string[] {
  if (!isRecord(value)) return [];
  return Object.keys(value).sort();
}

/** Generates CycloneDX 1.5 and SPDX 2.3 documents from npm manifests. */
export class SbomGenerator {
  private readonly rootDir: string;
  private readonly now: () => Date;

  constructor(options: SbomGeneratorOptions = {}) {
    this.rootDir = options.rootDir ?? process.cwd();
    this.now = options.now ?? (() => new Date());
  }

  /** Parses `package.json` into a normalized manifest. */
  readManifest(): SbomPackageManifest {
    const raw = readJson(join(this.rootDir, 'package.json'), 'package.json');
    if (!isRecord(raw)) throw new Error('package.json must contain a JSON object');
    const dependencies: Record<string, string> = {};
    if (isRecord(raw.dependencies)) {
      for (const [name, spec] of Object.entries(raw.dependencies)) {
        if (typeof spec === 'string') dependencies[name] = spec;
      }
    }
    const devDependencies: Record<string, string> = {};
    if (isRecord(raw.devDependencies)) {
      for (const [name, spec] of Object.entries(raw.devDependencies)) {
        if (typeof spec === 'string') devDependencies[name] = spec;
      }
    }
    return {
      name: typeof raw.name === 'string' ? raw.name : 'unknown',
      version: typeof raw.version === 'string' ? raw.version : '0.0.0',
      dependencies,
      devDependencies,
    };
  }

  /** Parses `package-lock.json` lockfileVersion 2 or 3 into components. */
  readComponents(manifest: SbomPackageManifest): SbomComponent[] {
    const raw = readJson(join(this.rootDir, 'package-lock.json'), 'package-lock.json');
    if (!isRecord(raw)) throw new Error('package-lock.json must contain a JSON object');
    const lockVersion = raw.lockfileVersion;
    if (lockVersion !== 2 && lockVersion !== 3) {
      throw new Error(
        `Unsupported lockfileVersion ${String(lockVersion)}; expected 2 or 3.`,
      );
    }
    const packages = raw.packages;
    if (!isRecord(packages)) {
      throw new Error('package-lock.json has no "packages" map (requires lockfileVersion 2 or 3).');
    }

    const components: SbomComponent[] = [];
    for (const [path, value] of Object.entries(packages)) {
      if (path === '' || !isRecord(value)) continue;
      const name =
        typeof value.name === 'string' && value.name !== ''
          ? value.name
          : nameFromPath(path);
      const version = typeof value.version === 'string' ? value.version : '';
      const integrity =
        typeof value.integrity === 'string' && value.integrity !== '' ? value.integrity : null;
      const resolved =
        typeof value.resolved === 'string' && value.resolved !== '' ? value.resolved : null;

      components.push({
        name,
        version,
        purl: buildPurl(name, version),
        license: licenseFrom(value.license),
        integrity,
        sha512Hex: sha512HexFromIntegrity(integrity),
        resolved,
        registry: hostOf(resolved),
        dev: value.dev === true || value.devOptional === true,
        dependencies: stringDependencies(value.dependencies),
        path,
      });
    }
    return components.sort((a, b) => a.path.localeCompare(b.path) || a.name.localeCompare(b.name));
  }

  /** Flags hygiene problems in components and the root manifest. */
  audit(manifest: SbomPackageManifest, components: SbomComponent[]): SbomFinding[] {
    const findings: SbomFinding[] = [];

    const checkSpecs = (specs: Record<string, string>): void => {
      for (const [name, spec] of Object.entries(specs)) {
        if (spec === '' || spec === '*' || spec === 'latest' || /^[xX]$/.test(spec)) {
          findings.push({
            rule: SBOM_RULES.unpinnedVersion,
            severity: 'warning',
            message: `Dependency "${name}" uses an unpinned wildcard version (${spec || 'empty'})`,
            component: name,
            suggestion: 'Pin the dependency to an exact version for reproducible builds.',
          });
        }
      }
    };
    checkSpecs(manifest.dependencies);
    checkSpecs(manifest.devDependencies);

    for (const component of components) {
      if (component.integrity === null || component.sha512Hex === null) {
        findings.push({
          rule: SBOM_RULES.missingIntegrity,
          severity: 'warning',
          message: `Component "${component.name}@${component.version}" has no SHA-512 integrity hash`,
          component: component.purl,
          suggestion: 'Regenerate the lockfile with npm so every tarball has an integrity digest.',
        });
      }
      if (component.version === '' || component.version.includes('*')) {
        findings.push({
          rule: SBOM_RULES.unpinnedVersion,
          severity: 'warning',
          message: `Component "${component.name}" has an unpinned or missing version (${component.version || 'empty'})`,
          component: component.purl,
          suggestion: 'Resolve the dependency to an exact lockfile version.',
        });
      }
      if (component.registry !== null && component.registry !== OFFICIAL_REGISTRY) {
        findings.push({
          rule: SBOM_RULES.nonOfficialRegistry,
          severity: 'warning',
          message: `Component "${component.name}@${component.version}" resolves from ${component.registry}, not ${OFFICIAL_REGISTRY}`,
          component: component.purl,
          suggestion: 'Use the official npm registry or explicitly approve the mirror.',
        });
      }
    }
    return findings;
  }

  private dependencyPurls(components: SbomComponent[]): Map<string, string> {
    const byName = new Map<string, string>();
    for (const component of components) {
      if (!byName.has(component.name)) byName.set(component.name, component.purl);
    }
    return byName;
  }

  /** Emits a CycloneDX 1.5 JSON object. */
  toCycloneDx(
    manifest: SbomPackageManifest,
    components: SbomComponent[],
    findings: SbomFinding[],
  ): Record<string, unknown> {
    const rootPurl = buildPurl(manifest.name, manifest.version);
    const byName = this.dependencyPurls(components);

    const cdxComponents = components.map((component) => {
      const entry: Record<string, unknown> = {
        type: 'library',
        name: component.name,
        version: component.version,
        purl: component.purl,
        scope: component.dev ? 'optional' : 'required',
      };
      if (component.license !== null) {
        if (/^[A-Za-z0-9.+-]+$/.test(component.license)) {
          entry.licenses = [{ license: { id: component.license } }];
        } else {
          entry.licenses = [{ expression: component.license }];
        }
      }
      if (component.sha512Hex !== null) {
        entry.hashes = [{ alg: 'SHA-512', content: component.sha512Hex }];
      }
      if (component.resolved !== null) entry.externalReferences = [{ type: 'distribution', url: component.resolved }];
      return entry;
    });

    const cdxDependencies: Record<string, unknown>[] = [
      {
        ref: rootPurl,
        dependsOn: [...Object.keys(manifest.dependencies), ...Object.keys(manifest.devDependencies)]
          .map((name) => byName.get(name))
          .filter((purl): purl is string => purl !== undefined)
          .sort(),
      },
    ];
    for (const component of components) {
      cdxDependencies.push({
        ref: component.purl,
        dependsOn: component.dependencies
          .map((name) => byName.get(name))
          .filter((purl): purl is string => purl !== undefined)
          .sort(),
      });
    }

    return {
      bomFormat: 'CycloneDX',
      specVersion: '1.5',
      serialNumber: `urn:uuid:${randomUUID()}`,
      version: 1,
      metadata: {
        timestamp: this.now().toISOString(),
        tools: [{ vendor: 'anchor-tools', name: TOOL_NAME, version: TOOL_VERSION }],
        component: {
          type: 'application',
          name: manifest.name,
          version: manifest.version,
          purl: rootPurl,
        },
      },
      components: cdxComponents,
      dependencies: cdxDependencies,
      ...(findings.length > 0 ? { properties: [{ name: 'sbom:findings', value: String(findings.length) }] } : {}),
    };
  }

  /** Emits an SPDX 2.3 JSON object. */
  toSpdx(
    manifest: SbomPackageManifest,
    components: SbomComponent[],
    _findings: SbomFinding[],
  ): Record<string, unknown> {
    const rootId = 'SPDXRef-RootPackage';
    const rootPurl = buildPurl(manifest.name, manifest.version);
    const byName = this.dependencyPurls(components);
    const idByName = new Map<string, string>();
    const ids = new Map<SbomComponent, string>();
    components.forEach((component, index) => {
      const id = `SPDXRef-Package-${index + 1}`;
      ids.set(component, id);
      if (!idByName.has(component.name)) idByName.set(component.name, id);
    });

    const spdxPackages: Record<string, unknown>[] = [
      {
        SPDXID: rootId,
        name: manifest.name,
        versionInfo: manifest.version,
        downloadLocation: 'NOASSERTION',
        filesAnalyzed: false,
        licenseConcluded: 'NOASSERTION',
        licenseDeclared: 'NOASSERTION',
        externalRefs: [
          {
            referenceCategory: 'PACKAGE-MANAGER',
            referenceType: 'purl',
            referenceLocator: rootPurl,
          },
        ],
      },
      ...components.map((component) => ({
        SPDXID: ids.get(component) as string,
        name: component.name,
        versionInfo: component.version,
        downloadLocation: component.resolved ?? 'NOASSERTION',
        filesAnalyzed: false,
        licenseConcluded: component.license ?? 'NOASSERTION',
        licenseDeclared: component.license ?? 'NOASSERTION',
        ...(component.sha512Hex !== null
          ? { checksums: [{ algorithm: 'SHA512', checksumValue: component.sha512Hex }] }
          : {}),
        externalRefs: [
          {
            referenceCategory: 'PACKAGE-MANAGER',
            referenceType: 'purl',
            referenceLocator: component.purl,
          },
        ],
      })),
    ];

    const relationships: Record<string, string>[] = [
      {
        spdxElementId: 'SPDXRef-DOCUMENT',
        relationshipType: 'DESCRIBES',
        relatedSpdxElement: rootId,
      },
    ];
    const rootDeps = new Set(
      [...Object.keys(manifest.dependencies), ...Object.keys(manifest.devDependencies)]
        .map((name) => idByName.get(name))
        .filter((id): id is string => id !== undefined),
    );
    for (const id of [...rootDeps].sort()) {
      relationships.push({
        spdxElementId: rootId,
        relationshipType: 'DEPENDS_ON',
        relatedSpdxElement: id,
      });
    }
    for (const component of components) {
      const from = ids.get(component) as string;
      const deps = new Set(
        component.dependencies
          .map((name) => idByName.get(name))
          .filter((id): id is string => id !== undefined),
      );
      for (const id of [...deps].sort()) {
        relationships.push({
          spdxElementId: from,
          relationshipType: 'DEPENDS_ON',
          relatedSpdxElement: id,
        });
      }
    }

    return {
      spdxVersion: 'SPDX-2.3',
      dataLicense: 'CC0-1.0',
      SPDXID: 'SPDXRef-DOCUMENT',
      name: `${manifest.name}-sbom`,
      documentNamespace: `https://stellar-toml-lint.dev/sbom/${randomUUID()}`,
      creationInfo: {
        created: this.now().toISOString(),
        creators: [`Tool: ${TOOL_NAME}-${TOOL_VERSION}`],
      },
      packages: spdxPackages,
      relationships,
    };
  }

  /** Builds the requested SBOM document, components, and audit findings. */
  generate(format: SbomFormat): SbomDocument {
    const manifest = this.readManifest();
    const components = this.readComponents(manifest);
    const findings = this.audit(manifest, components);
    const bom = format === 'cyclonedx'
      ? this.toCycloneDx(manifest, components, findings)
      : this.toSpdx(manifest, components, findings);
    return { format, bom, components, findings };
  }
}

function parseSbomArgs(argv: string[]): {
  format: SbomFormat;
  out?: string;
  dir?: string;
  help?: boolean;
} | { error: string } {
  let format: SbomFormat | undefined;
  let out: string | undefined;
  let dir: string | undefined;
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i] as string;
    if (arg === '--format' || arg === '-f') {
      const value = argv[++i];
      if (value !== 'cyclonedx' && value !== 'spdx') {
        return { error: 'generate-sbom: --format expects cyclonedx or spdx.' };
      }
      format = value;
    } else if (arg === '--out' || arg === '-o') {
      const value = argv[++i];
      if (value === undefined || value.startsWith('-')) {
        return { error: 'generate-sbom: --out expects a file path.' };
      }
      out = value;
    } else if (arg === '--dir') {
      const value = argv[++i];
      if (value === undefined || value.startsWith('-')) {
        return { error: 'generate-sbom: --dir expects a directory.' };
      }
      dir = value;
    } else if (arg === '--help' || arg === '-h') {
      return { format: 'cyclonedx', help: true };
    } else {
      return { error: `generate-sbom: unknown argument "${arg}".` };
    }
  }
  if (format === undefined) return { error: 'generate-sbom: --format is required.' };
  return {
    format,
    ...(out !== undefined ? { out } : {}),
    ...(dir !== undefined ? { dir } : {}),
  };
}

/** Parses and runs `stellar-toml-lint generate-sbom --format cyclonedx|spdx`. */
export function runGenerateSbomCli(argv: string[]): number {
  const parsed = parseSbomArgs(argv);
  if ('error' in parsed) {
    process.stderr.write(`${parsed.error}\n`);
    return 2;
  }
  if (parsed.help === true) {
    process.stdout.write(
      'USAGE\n  stellar-toml-lint generate-sbom --format cyclonedx|spdx [--out <file.json>] [--dir <dir>]\n',
    );
    return 0;
  }
  try {
    const generator = new SbomGenerator(
      parsed.dir !== undefined ? { rootDir: parsed.dir } : {},
    );
    const document = generator.generate(parsed.format);
    const json = JSON.stringify(document.bom, null, 2) + '\n';
    if (parsed.out !== undefined) {
      writeFileSync(parsed.out, json, 'utf8');
      process.stdout.write(`Wrote ${parsed.format} SBOM to ${parsed.out}\n`);
    } else {
      process.stdout.write(json);
    }
    for (const finding of document.findings) {
      process.stderr.write(`[${finding.severity}] ${finding.rule}: ${finding.message}\n`);
    }
    return 0;
  } catch (error) {
    process.stderr.write(`${error instanceof Error ? error.message : String(error)}\n`);
    return 2;
  }
}

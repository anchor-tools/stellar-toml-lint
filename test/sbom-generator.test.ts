import { afterEach, describe, expect, it, vi } from 'vitest';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  SBOM_RULES,
  SbomGenerator,
  buildPurl,
  runGenerateSbomCli,
} from '../src/supply-chain/sbomGenerator.js';

const tempDirs: string[] = [];

function project(pkg: unknown, lock: unknown): string {
  const dir = mkdtempSync(join(tmpdir(), 'sbom-test-'));
  tempDirs.push(dir);
  writeFileSync(join(dir, 'package.json'), typeof pkg === 'string' ? pkg : JSON.stringify(pkg));
  if (lock !== undefined) {
    writeFileSync(
      join(dir, 'package-lock.json'),
      typeof lock === 'string' ? lock : JSON.stringify(lock),
    );
  }
  return dir;
}

afterEach(() => {
  for (const dir of tempDirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

const sha512Integrity = 'sha512-' + Buffer.from('abc').toString('base64');

function lockV3(): Record<string, unknown> {
  return {
    name: 'demo-anchor',
    version: '1.2.3',
    lockfileVersion: 3,
    packages: {
      '': {
        name: 'demo-anchor',
        version: '1.2.3',
        dependencies: { dep: '^1.0.0' },
        devDependencies: { '@scope/tool': '^2.0.0' },
      },
      'node_modules/dep': {
        version: '1.0.5',
        resolved: 'https://registry.npmjs.org/dep/-/dep-1.0.5.tgz',
        integrity: sha512Integrity,
        license: 'MIT',
        dependencies: { nested: '^1.0.0' },
      },
      'node_modules/nested': {
        version: '1.0.0',
        resolved: 'https://mirror.example/nested.tgz',
        license: { type: 'Apache-2.0' },
      },
      'node_modules/@scope/tool': {
        version: '2.0.0',
        resolved: 'https://registry.npmjs.org/@scope/tool/-/tool-2.0.0.tgz',
        integrity: sha512Integrity,
        dev: true,
        license: 'MIT OR Apache-2.0',
      },
    },
  };
}

describe('buildPurl', () => {
  it('encodes unscoped and scoped npm package names', () => {
    expect(buildPurl('dep', '1.0.0')).toBe('pkg:npm/dep@1.0.0');
    expect(buildPurl('@scope/tool', '2.0.0')).toBe('pkg:npm/%40scope/tool@2.0.0');
    expect(buildPurl('@lonely', '1.0.0')).toBe('pkg:npm/%40lonely/@1.0.0');
  });
});

describe('SbomGenerator', () => {
  it('parses lockfileVersion 3 with licenses, digests, and dependency edges', () => {
    const dir = project(
      {
        name: 'demo-anchor',
        version: '1.2.3',
        dependencies: { dep: '^1.0.0' },
        devDependencies: { '@scope/tool': '^2.0.0', bad: 'not-a-string' },
      },
      lockV3(),
    );
    const generator = new SbomGenerator({
      rootDir: dir,
      now: () => new Date('2026-01-02T03:04:05.000Z'),
    });
    const manifest = generator.readManifest();
    expect(manifest.name).toBe('demo-anchor');
    const components = generator.readComponents();
    expect(components).toHaveLength(3);

    const dep = components.find((c) => c.name === 'dep');
    expect(dep?.purl).toBe('pkg:npm/dep@1.0.5');
    expect(dep?.license).toBe('MIT');
    expect(dep?.sha512Hex).toBe(Buffer.from('abc').toString('hex'));
    expect(dep?.dependencies).toEqual(['nested']);
    expect(dep?.dev).toBe(false);

    const nested = components.find((c) => c.name === 'nested');
    expect(nested?.integrity).toBeNull();
    expect(nested?.license).toBe('Apache-2.0');
    expect(nested?.registry).toBe('mirror.example');

    const scoped = components.find((c) => c.name === '@scope/tool');
    expect(scoped?.purl).toBe('pkg:npm/%40scope/tool@2.0.0');
    expect(scoped?.dev).toBe(true);

    const findings = generator.audit(manifest, components);
    expect(findings.some((f) => f.rule === SBOM_RULES.missingIntegrity)).toBe(true);
    expect(findings.some((f) => f.rule === SBOM_RULES.nonOfficialRegistry)).toBe(true);
  });

  it('parses lockfileVersion 2 and handles path-derived names and missing versions', () => {
    const dir = project(
      { name: 'v2-app', version: '0.0.1', dependencies: { a: '*' } },
      {
        lockfileVersion: 2,
        packages: {
          '': { name: 'v2-app' },
          'node_modules/a': {
            resolved: 'not a url',
            dependencies: { b: '1.0.0' },
          },
          'node_modules/a/node_modules/b': { version: '1.0.0', devOptional: true },
          'node_modules/bad-integrity': {
            version: '1.0.0',
            integrity: 'sha1-deadbeef',
            resolved: 'https://registry.npmjs.org/bad-integrity/-/bad-integrity-1.0.0.tgz',
          },
          'node_modules/alias': {
            name: 'real-name',
            version: '1.0.0',
            integrity: sha512Integrity,
          },
        },
      },
    );
    const generator = new SbomGenerator({ rootDir: dir });
    const manifest = generator.readManifest();
    const components = generator.readComponents();
    expect(components.map((c) => c.name)).toContain('a');
    expect(components.map((c) => c.name)).toContain('b');
    expect(components.find((c) => c.name === 'a')?.version).toBe('');
    expect(components.find((c) => c.name === 'b')?.dev).toBe(true);
    expect(components.find((c) => c.name === 'bad-integrity')?.sha512Hex).toBeNull();
    expect(components.find((c) => c.name === 'real-name')?.path).toBe('node_modules/alias');

    const findings = generator.audit(manifest, components);
    expect(findings.some((f) => f.rule === SBOM_RULES.unpinnedVersion && f.component === 'a')).toBe(
      true,
    );
    expect(findings.some((f) => f.rule === SBOM_RULES.unpinnedVersion && f.component === 'a')).toBe(
      true,
    );
    expect(findings.some((f) => f.message.includes('missing version'))).toBe(true);
    expect(findings.some((f) => f.message.includes('no SHA-512 integrity'))).toBe(true);
  });

  it('flags wildcard specs in devDependencies and latest', () => {
    const dir = project(
      { name: 'x', version: '1.0.0', devDependencies: { one: '*', two: 'latest', three: 'x' } },
      { lockfileVersion: 3, packages: { '': { name: 'x', version: '1.0.0' } } },
    );
    const generator = new SbomGenerator({ rootDir: dir });
    const document = generator.generate('cyclonedx');
    const unpinned = document.findings.filter((f) => f.rule === SBOM_RULES.unpinnedVersion);
    expect(unpinned).toHaveLength(3);
  });

  it('emits a CycloneDX 1.5 document with components and dependency graph', () => {
    const dir = project(
      {
        name: 'demo-anchor',
        version: '1.2.3',
        dependencies: { dep: '^1.0.0' },
        devDependencies: { '@scope/tool': '^2.0.0' },
      },
      lockV3(),
    );
    const generator = new SbomGenerator({
      rootDir: dir,
      now: () => new Date('2026-01-02T03:04:05.000Z'),
    });
    const document = generator.generate('cyclonedx');
    const bom = document.bom;
    expect(bom.bomFormat).toBe('CycloneDX');
    expect(bom.specVersion).toBe('1.5');
    expect(bom.serialNumber).toMatch(/^urn:uuid:/);
    expect((bom.metadata as any).timestamp).toBe('2026-01-02T03:04:05.000Z');
    expect((bom.metadata as any).component.purl).toBe('pkg:npm/demo-anchor@1.2.3');

    const components = bom.components as any[];
    expect(components).toHaveLength(3);
    const dep = components.find((c) => c.name === 'dep');
    expect(dep.hashes).toEqual([{ alg: 'SHA-512', content: Buffer.from('abc').toString('hex') }]);
    expect(dep.licenses).toEqual([{ license: { id: 'MIT' } }]);
    const scoped = components.find((c) => c.name === '@scope/tool');
    expect(scoped.licenses).toEqual([{ expression: 'MIT OR Apache-2.0' }]);
    expect(scoped.scope).toBe('optional');
    expect(scoped.externalReferences?.[0]?.type).toBe('distribution');
    const nested = components.find((c) => c.name === 'nested');
    expect(nested.hashes).toBeUndefined();
    expect(nested.licenses).toEqual([{ license: { id: 'Apache-2.0' } }]);

    const dependencies = bom.dependencies as any[];
    const rootDeps = dependencies.find((d) => d.ref === 'pkg:npm/demo-anchor@1.2.3');
    expect(rootDeps.dependsOn).toEqual(['pkg:npm/%40scope/tool@2.0.0', 'pkg:npm/dep@1.0.5']);
    const depDeps = dependencies.find((d) => d.ref === 'pkg:npm/dep@1.0.5');
    expect(depDeps.dependsOn).toEqual(['pkg:npm/nested@1.0.0']);
    expect(bom.properties).toEqual([{ name: 'sbom:findings', value: '2' }]);
  });

  it('emits an SPDX 2.3 document with packages and relationships', () => {
    const dir = project(
      {
        name: 'demo-anchor',
        version: '1.2.3',
        dependencies: { dep: '^1.0.0' },
        devDependencies: { '@scope/tool': '^2.0.0' },
      },
      lockV3(),
    );
    const generator = new SbomGenerator({
      rootDir: dir,
      now: () => new Date('2026-01-02T03:04:05.000Z'),
    });
    const document = generator.generate('spdx');
    const bom = document.bom;
    expect(bom.spdxVersion).toBe('SPDX-2.3');
    expect(bom.dataLicense).toBe('CC0-1.0');
    expect(bom.SPDXID).toBe('SPDXRef-DOCUMENT');
    expect((bom.creationInfo as any).created).toBe('2026-01-02T03:04:05.000Z');
    expect(String(bom.documentNamespace)).toMatch(/^https:\/\/stellar-toml-lint\.dev\/sbom\//);

    const packages = bom.packages as any[];
    expect(packages).toHaveLength(4);
    const dep = packages.find((p) => p.name === 'dep');
    expect(dep.downloadLocation).toContain('registry.npmjs.org');
    expect(dep.licenseDeclared).toBe('MIT');
    expect(dep.checksums).toEqual([
      { algorithm: 'SHA512', checksumValue: Buffer.from('abc').toString('hex') },
    ]);
    expect(dep.externalRefs[0].referenceLocator).toBe('pkg:npm/dep@1.0.5');
    const nested = packages.find((p) => p.name === 'nested');
    expect(nested.licenseDeclared).toBe('Apache-2.0');
    expect(nested.checksums).toBeUndefined();
    const noLicense = project(
      { name: 'x', version: '1.0.0' },
      {
        lockfileVersion: 3,
        packages: {
          '': { name: 'x', version: '1.0.0' },
          'node_modules/plain': { version: '1.0.0' },
        },
      },
    );
    const plainDoc = new SbomGenerator({ rootDir: noLicense }).generate('spdx');
    const plain = (plainDoc.bom.packages as any[]).find((p) => p.name === 'plain');
    expect(plain.licenseDeclared).toBe('NOASSERTION');
    expect(plain.downloadLocation).toBe('NOASSERTION');

    const relationships = bom.relationships as any[];
    expect(relationships[0]).toEqual({
      spdxElementId: 'SPDXRef-DOCUMENT',
      relationshipType: 'DESCRIBES',
      relatedSpdxElement: 'SPDXRef-RootPackage',
    });
    expect(
      relationships.some(
        (r) =>
          r.relationshipType === 'DEPENDS_ON' &&
          r.spdxElementId === 'SPDXRef-RootPackage' &&
          r.relatedSpdxElement === 'SPDXRef-Package-1',
      ),
    ).toBe(true);
  });

  it('throws useful errors for missing or invalid manifests and lockfiles', () => {
    const missing = project({ name: 'x', version: '1.0.0' }, undefined);
    expect(() => new SbomGenerator({ rootDir: missing }).generate('cyclonedx')).toThrow(
      /Could not read package-lock\.json/,
    );

    const badPkg = project('{not json', { lockfileVersion: 3, packages: {} });
    expect(() => new SbomGenerator({ rootDir: badPkg }).readManifest()).toThrow(
      /Could not parse package\.json/,
    );

    const arrayPkg = project('[]', { lockfileVersion: 3, packages: {} });
    expect(() => new SbomGenerator({ rootDir: arrayPkg }).readManifest()).toThrow(
      /must contain a JSON object/,
    );

    const noPkg = mkdtempSync(join(tmpdir(), 'sbom-empty-'));
    tempDirs.push(noPkg);
    expect(() => new SbomGenerator({ rootDir: noPkg }).readManifest()).toThrow(
      /Could not read package\.json/,
    );

    const v1 = project({ name: 'x', version: '1.0.0' }, { lockfileVersion: 1, dependencies: {} });
    expect(() => new SbomGenerator({ rootDir: v1 }).generate('cyclonedx')).toThrow(
      /Unsupported lockfileVersion 1/,
    );

    const noPackages = project({ name: 'x', version: '1.0.0' }, { lockfileVersion: 3 });
    expect(() => new SbomGenerator({ rootDir: noPackages }).generate('cyclonedx')).toThrow(
      /no "packages" map/,
    );

    const arrayLock = project(
      { name: 'x', version: '1.0.0' },
      { lockfileVersion: 3, packages: [] },
    );
    expect(() => new SbomGenerator({ rootDir: arrayLock }).generate('cyclonedx')).toThrow(
      /no "packages" map/,
    );
  });
});

describe('runGenerateSbomCli', () => {
  function capture(): { out: string[]; err: string[]; restore: () => void } {
    const out: string[] = [];
    const err: string[] = [];
    const outSpy = vi.spyOn(process.stdout, 'write').mockImplementation((chunk: unknown) => {
      out.push(String(chunk));
      return true;
    });
    const errSpy = vi.spyOn(process.stderr, 'write').mockImplementation((chunk: unknown) => {
      err.push(String(chunk));
      return true;
    });
    return {
      out,
      err,
      restore: () => {
        outSpy.mockRestore();
        errSpy.mockRestore();
      },
    };
  }

  it('prints a CycloneDX SBOM to stdout and writes to --out', () => {
    const dir = project(
      { name: 'demo', version: '1.0.0' },
      {
        lockfileVersion: 3,
        packages: {
          '': { name: 'demo', version: '1.0.0' },
          'node_modules/a': { version: '1.0.0', integrity: sha512Integrity },
        },
      },
    );
    const io = capture();
    try {
      expect(runGenerateSbomCli(['--format', 'cyclonedx', '--dir', dir])).toBe(0);
      const bom = JSON.parse(io.out.join(''));
      expect(bom.bomFormat).toBe('CycloneDX');

      const outFile = join(dir, 'sbom.json');
      expect(runGenerateSbomCli(['-f', 'spdx', '-o', outFile, '--dir', dir])).toBe(0);
      expect(JSON.parse(readFileSync(outFile, 'utf8')).spdxVersion).toBe('SPDX-2.3');
      expect(io.out.join('')).toContain('Wrote spdx SBOM');

      const warnDir = project(
        { name: 'warn', version: '1.0.0' },
        {
          lockfileVersion: 3,
          packages: {
            '': { name: 'warn', version: '1.0.0' },
            'node_modules/nohash': { version: '1.0.0' },
          },
        },
      );
      expect(runGenerateSbomCli(['--format', 'cyclonedx', '--dir', warnDir])).toBe(0);
      expect(io.err.join('')).toContain('sbom-missing-integrity');
    } finally {
      io.restore();
    }
  });

  it('validates arguments and catches generation errors', () => {
    const io = capture();
    try {
      expect(runGenerateSbomCli([])).toBe(2);
      expect(runGenerateSbomCli(['--format', 'xml'])).toBe(2);
      expect(runGenerateSbomCli(['--format', 'spdx', '--out'])).toBe(2);
      expect(runGenerateSbomCli(['--format', 'spdx', '--dir'])).toBe(2);
      expect(runGenerateSbomCli(['--wat'])).toBe(2);
      expect(runGenerateSbomCli(['--help'])).toBe(0);
      expect(runGenerateSbomCli(['--format', 'spdx', '--dir', '/definitely/not/here'])).toBe(2);
      expect(io.out.join('')).toContain('USAGE');
      expect(io.err.join('')).toContain('Could not read');
    } finally {
      io.restore();
    }
  });
});

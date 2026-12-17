import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import {
  declaredLicense,
  evaluateSpdx,
  LICENSE_POLICIES,
  LicenseComplianceScanner,
  parseLicensePolicy,
  parseSpdxExpression,
  renderLicenseReport,
  SpdxSyntaxError,
  type LicensePolicy,
} from '../../src/supply-chain/licenseScanner.js';

const permissive = LICENSE_POLICIES.permissive as LicensePolicy;
const apache = LICENSE_POLICIES['apache2-compatible'] as LicensePolicy;
const scanner = new LicenseComplianceScanner();
const verdict = (expression: string, policy = permissive) =>
  evaluateSpdx(parseSpdxExpression(expression), policy).verdict;

describe('parseSpdxExpression', () => {
  it('binds WITH tighter than AND, and AND tighter than OR', () => {
    expect(parseSpdxExpression('MIT OR Apache-2.0 WITH LLVM-exception AND BSD-3-Clause')).toEqual({
      type: 'or',
      children: [
        { type: 'license', id: 'MIT', plus: false },
        {
          type: 'and',
          children: [
            { type: 'license', id: 'Apache-2.0', plus: false, exception: 'LLVM-exception' },
            { type: 'license', id: 'BSD-3-Clause', plus: false },
          ],
        },
      ],
    });
  });

  it('honours parentheses', () => {
    expect(parseSpdxExpression('(MIT OR Apache-2.0) AND BSD-3-Clause')).toMatchObject({
      type: 'and',
      children: [{ type: 'or' }, { id: 'BSD-3-Clause' }],
    });
  });

  it('canonicalizes case and accepts +, lowercase operators and LicenseRef', () => {
    expect(parseSpdxExpression('apache-2.0+')).toEqual({
      type: 'license',
      id: 'Apache-2.0',
      plus: true,
    });
    expect(parseSpdxExpression('mit or isc')).toMatchObject({ type: 'or' });
    expect(parseSpdxExpression('DocumentRef-x:LicenseRef-Acme')).toMatchObject({
      id: 'DocumentRef-x:LicenseRef-Acme',
    });
  });

  it.each([
    ['', 'end of the input', 0],
    ['MIT OR', 'end of the input', 6],
    ['AND MIT', 'found AND', 0],
    ['(MIT', 'Expected ")"', 4],
    ['MIT)', 'Unexpected ")"', 3],
    ['MIT Apache-2.0', 'Unexpected "Apache-2.0"', 4],
    ['Apache 2.0', '"Apache" is not an SPDX', 0],
    ['MIT WITH', '"" is not an SPDX license exception', 8],
    ['MIT WITH nonsense', '"nonsense" is not an SPDX license exception', 9],
    ['MIT Or ISC', 'Unexpected "Or"', 4],
  ])('rejects %j', (source, message, offset) => {
    let error: unknown;
    try {
      parseSpdxExpression(source);
    } catch (caught) {
      error = caught;
    }
    expect(error).toBeInstanceOf(SpdxSyntaxError);
    expect((error as SpdxSyntaxError).message).toContain(message);
    expect((error as SpdxSyntaxError).offset).toBe(offset);
  });

  it('refuses hostile nesting but not a long flat chain', () => {
    expect(() => parseSpdxExpression('('.repeat(100_000))).toThrow(SpdxSyntaxError);
    expect(verdict(Array(20_000).fill('MIT').join(' OR '))).toBe('allow');
  });
});

describe('evaluateSpdx', () => {
  it.each([
    ['MIT OR GPL-3.0', 'allow'],
    ['MIT AND GPL-3.0', 'deny'],
    ['(MIT OR GPL-3.0-only) AND BSD-3-Clause', 'allow'],
    ['(GPL-2.0-only OR AGPL-3.0-only) AND MIT', 'deny'],
    ['LGPL-3.0+', 'deny'],
    ['SSPL-1.0', 'deny'],
    ['Apache-2.0+', 'allow'],
    ['Apache-2.0 WITH LLVM-exception', 'allow'],
    ['LicenseRef-Acme', 'review'],
    ['MPL-2.0', 'deny'],
  ])('permissive: %s is %s', (expression, expected) => {
    expect(verdict(expression)).toBe(expected);
  });

  it('sends weak copyleft and the classpath exception to review under apache2-compatible', () => {
    expect(verdict('MPL-2.0', apache)).toBe('review');
    expect(verdict('GPL-2.0-only WITH Classpath-exception-2.0', apache)).toBe('review');
    expect(verdict('GPL-2.0-only', apache)).toBe('deny');
  });

  it('names only the licenses that decided the verdict', () => {
    const tree = parseSpdxExpression('MIT AND GPL-3.0+ AND GPL-2.0 WITH Classpath-exception-2.0');
    expect(evaluateSpdx(tree, permissive).licenses).toEqual([
      'GPL-3.0+',
      'GPL-2.0 WITH Classpath-exception-2.0',
    ]);
  });

  it('matches GNU variants by family, or exactly when the policy has a suffix', () => {
    const only = parseLicensePolicy({ deny: ['GPL-2.0-only'], allow: ['GPL-3.0+'] });
    expect(verdict('GPL-2.0', only)).toBe('deny');
    expect(verdict('GPL-2.0-or-later', only)).toBe('review');
    expect(verdict('GPL-3.0-or-later', only)).toBe('allow');
    expect(verdict('GPL-3.0+', only)).toBe('allow');
    expect(verdict('GPL-3.0-only', only)).toBe('review');
  });
});

describe('declaredLicense', () => {
  it.each([
    [{ license: ' MIT ' }, 'MIT'],
    [{ license: { type: 'ISC', url: 'x' } }, 'ISC'],
    [{ licenses: [{ type: 'MIT' }, { type: 'Apache-2.0' }] }, '(MIT) OR (Apache-2.0)'],
    [{ licenses: [{ type: 'MIT' }] }, 'MIT'],
    [{ licenses: 'BSD-2-Clause' }, 'BSD-2-Clause'],
    [{ license: 7 }, ''],
    [{}, ''],
  ])('reads %j', (manifest, expected) => {
    expect(declaredLicense(manifest)).toBe(expected);
  });
});

describe('parseLicensePolicy', () => {
  it('applies defaults', () => {
    expect(parseLicensePolicy({ name: 'corp', deny: ['GPL-*'], waivers: { a: 'ok' } })).toEqual({
      name: 'corp',
      allow: [],
      review: [],
      deny: ['GPL-*'],
      unlisted: 'review',
      unknown: 'deny',
      waivers: { a: 'ok' },
    });
  });

  it('lists every mistake, so a typo cannot silently permit a license', () => {
    expect(() => parseLicensePolicy([])).toThrow('JSON object');
    let text = '';
    try {
      parseLicensePolicy({
        alow: [],
        allow: 'MIT',
        review: ['MIT OR ISC'],
        deny: ['GLP-3.0', 'GLP-*'],
        unlisted: 'maybe',
        waivers: { a: '' },
      });
    } catch (error) {
      text = (error as Error).message;
    }
    for (const part of [
      'unknown field "alow"',
      'allow must be an array',
      'must be a single license',
      '"GLP-3.0" is not an SPDX',
      '"GLP-*" matches no SPDX',
      'unlisted must be one of',
      'must give a reason',
    ]) {
      expect(text).toContain(part);
    }
    expect(() => parseLicensePolicy({ waivers: [] })).toThrow('waivers must be an object');
  });
});

describe('LicenseComplianceScanner', () => {
  let root: string;
  beforeEach(() => {
    root = mkdtempSync(join(tmpdir(), 'license-scan-'));
  });
  afterEach(() => {
    rmSync(root, { recursive: true, force: true });
  });
  const write = (path: string, value: unknown): void => {
    mkdirSync(dirname(join(root, path)), { recursive: true });
    writeFileSync(join(root, path), typeof value === 'string' ? value : JSON.stringify(value));
  };
  const lock = (packages: Record<string, unknown>): void =>
    write('package-lock.json', { lockfileVersion: 3, packages });

  it('reports copyleft with the shortest dependency path', () => {
    lock({
      '': { name: 'app', dependencies: { a: '1' }, devDependencies: { d: '1' } },
      'node_modules/a': {
        version: '1.0.0',
        license: 'MIT',
        dependencies: { b: '1', missing: '1' },
      },
      'node_modules/a/node_modules/b': {
        version: '1.1.0',
        license: 'MIT',
        optionalDependencies: { '@s/c': '1' },
      },
      'node_modules/b': { version: '2.0.0', license: 'MIT' },
      'node_modules/@s/c': { version: '3.0.0', license: 'AGPL-3.0-only', dependencies: { a: '1' } },
      'node_modules/d': { version: '1.0.0', license: 'GPL-3.0', dev: true },
    });
    const report = scanner.scan({ root, policy: permissive });
    expect(report).toMatchObject({ ok: false, scanned: 5 });
    expect(report.findings).toMatchObject([
      {
        kind: 'strong-copyleft',
        package: '@s/c',
        location: 'node_modules/@s/c',
        dependencyPath: ['app', 'a@1.0.0', 'b@1.1.0', '@s/c@3.0.0'],
      },
      { package: 'd', dependencyPath: ['app', 'd@1.0.0'] },
    ]);
    const production = scanner.scan({ root, policy: permissive, omitDev: true });
    expect(production.findings.map((finding) => finding.package)).toEqual(['@s/c']);
  });

  it('flags missing, unlicensed and freeform licenses', () => {
    lock({
      '': {},
      'node_modules/a': { version: '1.0.0' },
      'node_modules/b': { version: '1.0.0', license: 'UNLICENSED' },
      'node_modules/c': { version: '1.0.0', license: 'SEE LICENSE IN LICENSE.md' },
      'node_modules/d': 'corrupt',
    });
    const report = scanner.scan({ root, policy: permissive });
    expect(report.findings.map((finding) => finding.kind)).toEqual([
      'missing-license',
      'unlicensed',
      'invalid-expression',
    ]);
    expect(report.findings[0]?.dependencyPath).toEqual(['(extraneous)', 'a@1.0.0']);

    const lenient = { ...permissive, unknown: 'allow' as const };
    expect(scanner.scan({ root, policy: lenient }).findings.map((finding) => finding.kind)).toEqual(
      ['unlicensed'],
    );
  });

  it('waives by name or exact version and keeps a record', () => {
    lock({
      '': { name: 'app' },
      'node_modules/a': { version: '1.0.0', license: 'GPL-3.0' },
      'node_modules/b': { version: '1.0.0', license: 'GPL-3.0' },
      'node_modules/c': { version: '2.0.0', license: 'GPL-3.0' },
      'node_modules/e': { version: '2.0.0', license: 'LicenseRef-x' },
    });
    const policy = { ...permissive, waivers: { a: 'bought', 'b@1.0.0': 'ok', 'c@1.0.0': 'old' } };
    const report = scanner.scan({ root, policy });
    expect(report.waived.map((entry) => entry.package)).toEqual(['a', 'b']);
    // Denials sort ahead of reviews.
    expect(report.findings.map((finding) => [finding.package, finding.verdict])).toEqual([
      ['c', 'deny'],
      ['e', 'review'],
    ]);
    const text = renderLicenseReport(report);
    expect(text).toContain('FAIL');
    expect(text).toContain('WAIVED a@1.0.0 (GPL-3.0): bought');
    expect(text).toContain('4 packages scanned, 1 denied, 1 to review, 2 waived');
  });

  it('follows workspace links and scans the target once', () => {
    lock({
      '': { name: 'app' },
      'node_modules/pack': { resolved: 'packages/pack', link: true },
      'packages/pack': { version: '1.0.0', license: 'MIT', devDependencies: { x: '1' } },
      'packages/unnamed': { version: '1.0.0', license: 'GPL-3.0' },
      'node_modules/x': { version: '1.0.0', license: 'GPL-2.0' },
    });
    const report = scanner.scan({ root, policy: permissive });
    expect(report.scanned).toBe(3);
    expect(report.findings.map((finding) => finding.dependencyPath)).toEqual([
      ['(extraneous)', 'unnamed@1.0.0'],
      ['app', 'pack@1.0.0', 'x@1.0.0'],
    ]);
  });

  it('prefers the installed manifest unless its version differs from the lock', () => {
    lock({
      '': { name: 'app' },
      'node_modules/a': { version: '1.0.0', license: 'MIT' },
      'node_modules/b': { version: '1.0.0', license: 'MIT' },
      'node_modules/c': { version: '1.0.0', license: 'MIT' },
    });
    write('node_modules/a/package.json', { version: '1.0.0', licenses: [{ type: 'GPL-3.0' }] });
    write('node_modules/b/package.json', { version: '9.0.0', license: 'GPL-3.0' });
    write('node_modules/c/package.json', { version: '1.0.0' });
    expect(
      scanner.scan({ root, policy: permissive }).findings.map((finding) => finding.package),
    ).toEqual(['a']);
  });

  it('walks node_modules when there is no lockfile', () => {
    write('node_modules/.bin/tool', '');
    write('node_modules/empty/readme.md', '');
    write('node_modules/a/package.json', { name: 'a', version: '1.0.0', license: 'MIT' });
    write('node_modules/a/node_modules/@s/b/package.json', {
      version: '1.0.0',
      license: 'OSL-3.0',
    });
    const bare = scanner.scan({ root, policy: permissive });
    expect(bare.findings).toMatchObject([
      { package: '@s/b', location: 'node_modules/a/node_modules/@s/b' },
    ]);
    write('package.json', { name: 'app', dependencies: { a: '1' } });
    write('node_modules/a/package.json', {
      version: '1.0.0',
      license: 'MIT',
      dependencies: { '@s/b': '1' },
    });
    expect(scanner.scan({ root, policy: permissive }).findings[0]?.dependencyPath).toEqual([
      'app',
      'a@1.0.0',
      '@s/b@1.0.0',
    ]);
  });

  it('copes with a lockfile that has no root entry', () => {
    lock({ 'node_modules/a': { version: '1.0.0', license: 'MIT' } });
    const report = scanner.scan({ root, policy: permissive });
    expect(report.ok).toBe(true);
    expect(renderLicenseReport(report)).toContain('PASS');
  });

  it('rejects projects it cannot read', () => {
    expect(() => scanner.scan({ root, policy: permissive })).toThrow('No package-lock.json');
    write('package-lock.json', { lockfileVersion: 1, dependencies: {} });
    expect(() => scanner.scan({ root, policy: permissive })).toThrow('lockfileVersion 2 and 3');
    write('package-lock.json', '[]');
    expect(() => scanner.scan({ root, policy: permissive })).toThrow('must contain a JSON object');
    write('package-lock.json', '{');
    expect(() => scanner.scan({ root, policy: permissive })).toThrow('Could not read');
  });

  it('does not let a manifest write escape sequences to the terminal', () => {
    lock({ '': {}, 'node_modules/a': { version: '1\u001b[2K', license: '\u001b[32mMIT' } });
    expect(renderLicenseReport(scanner.scan({ root, policy: permissive }))).not.toContain('\u001b');
  });
});

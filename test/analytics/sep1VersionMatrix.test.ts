import { describe, expect, it } from 'vitest';
import { parse as parseToml } from 'smol-toml';
import {
  LATEST_SEP1_VERSION,
  RULE_DEPRECATED,
  RULE_FORWARD_LEAK,
  RULE_INVALID,
  RULE_MISSING,
  RULE_UNKNOWN,
  SEP1_FIELD_TIMELINE,
  SEP1_VERSIONS,
  Sep1VersionError,
  Sep1VersionMatrixChecker,
  compareSemver,
  parseCompareRange,
  parseSemver,
  renderMatrixMarkdown,
  renderMatrixText,
} from '../../src/analytics/sep1VersionMatrix.js';
import { lint } from '../../src/lint.js';

const checker = new Sep1VersionMatrixChecker();
const doc = (source: string): Record<string, unknown> =>
  parseToml(source) as Record<string, unknown>;

describe('semver helpers', () => {
  it('parses strict MAJOR.MINOR.PATCH only', () => {
    expect(parseSemver('2.6.0')).toEqual({ major: 2, minor: 6, patch: 0 });
    for (const bad of ['2.6', '2.6.0.1', 'v2.6.0', '2.06.0', '2.6.x', '', '2.-1.0', '1e3.0.0']) {
      expect(parseSemver(bad)).toBeUndefined();
    }
  });

  it('orders by major, minor, then patch, numerically', () => {
    expect(compareSemver('2.0.0', '2.0.0')).toBe(0);
    expect(compareSemver('2.10.0', '2.9.0')).toBeGreaterThan(0);
    expect(compareSemver('2.1.0', '2.1.1')).toBeLessThan(0);
    expect(compareSemver('3.0.0', '2.99.99')).toBeGreaterThan(0);
    expect(compareSemver('1.9.9', '2.0.0')).toBeLessThan(0);
  });

  it('throws on either side being malformed', () => {
    expect(() => compareSemver('x', '2.0.0')).toThrow(Sep1VersionError);
    expect(() => compareSemver('2.0.0', 'y')).toThrow('y');
  });

  it('parses compare ranges', () => {
    expect(parseCompareRange('2.0.0..2.6.0')).toEqual({ from: '2.0.0', to: '2.6.0' });
    for (const bad of ['2.0.0', '2.0.0..', '..2.6.0', '2.0.0..2.1.0..2.2.0', '']) {
      expect(() => parseCompareRange(bad)).toThrow(Sep1VersionError);
    }
  });
});

describe('timeline', () => {
  it('covers 2.0.0 through 2.7.0 and every entry names a known revision', () => {
    expect(SEP1_VERSIONS[0]).toBe('2.0.0');
    expect(LATEST_SEP1_VERSION).toBe('2.7.0');
    expect(checker.versions()).toBe(SEP1_VERSIONS);
    for (const change of SEP1_FIELD_TIMELINE) expect(SEP1_VERSIONS).toContain(change.version);
  });

  it('reports where a field entered the spec', () => {
    expect(checker.introducedIn('VERSION')).toBe('2.0.0');
    expect(checker.introducedIn('HORIZON_URL')).toBe('2.1.0');
    expect(checker.introducedIn('ANCHOR_QUOTE_SERVER')).toBe('2.4.0');
    expect(checker.introducedIn('CURRENCIES[].contract')).toBe('2.6.0');
    expect(checker.introducedIn('WEB_AUTH_FOR_CONTRACTS_ENDPOINT')).toBe('2.7.0');
    // Only ever modified, so it has been there from the start.
    expect(checker.introducedIn('ORG_LICENSE_TYPE')).toBe('2.0.0');
    expect(checker.introducedIn('NOT_A_SEP1_FIELD')).toBeUndefined();
    expect(checker.deprecatedIn('AUTH_SERVER')).toBe('2.3.0');
    expect(checker.deprecatedIn('HORIZON_URL')).toBeUndefined();
    expect(checker.deprecatedIn('NOT_A_SEP1_FIELD')).toBeUndefined();
  });

  it('resolves a declared version to the newest revision not above it', () => {
    expect(checker.resolveRevision('2.3.5')).toBe('2.3.0');
    expect(checker.resolveRevision('2.0.0')).toBe('2.0.0');
    expect(checker.resolveRevision('9.0.0')).toBe('2.7.0');
    expect(checker.resolveRevision('1.9.0')).toBeUndefined();
  });
});

describe('compare', () => {
  it('lists added, modified and deprecated fields across the full range', () => {
    const matrix = checker.compare('2.0.0', '2.7.0');
    expect(matrix.reversed).toBe(false);
    expect(matrix.steps).toEqual([...SEP1_VERSIONS]);
    expect(matrix.added.map((c) => c.field)).toEqual(
      expect.arrayContaining([
        'HORIZON_URL',
        'DIRECT_PAYMENT_SERVER',
        'ANCHOR_QUOTE_SERVER',
        'CURRENCIES[].contract',
        'WEB_AUTH_FOR_CONTRACTS_ENDPOINT',
      ]),
    );
    expect(matrix.deprecated.map((c) => c.field)).toEqual(['AUTH_SERVER']);
    expect(matrix.modified.map((c) => c.field)).toContain('CURRENCIES[].anchor_asset_type');
  });

  it('covers 2.0.0..2.6.0 without the 2.7.0 additions', () => {
    const matrix = checker.compare('2.0.0', '2.6.0');
    const added = matrix.added.map((c) => c.field);
    expect(added).toContain('CURRENCIES[].contract');
    expect(added).not.toContain('WEB_AUTH_FOR_CONTRACTS_ENDPOINT');
  });

  it('treats the start as exclusive and the end as inclusive for every minor transition', () => {
    const transitions = checker.transitions();
    expect(transitions).toHaveLength(SEP1_VERSIONS.length - 1);
    transitions.forEach((matrix, i) => {
      expect(matrix.from).toBe(SEP1_VERSIONS[i]);
      expect(matrix.to).toBe(SEP1_VERSIONS[i + 1]);
      for (const change of [...matrix.added, ...matrix.modified, ...matrix.deprecated]) {
        expect(change.version).toBe(matrix.to);
      }
    });
    // Every timeline entry shows up in exactly one transition.
    const all = transitions.flatMap((m) => [...m.added, ...m.modified, ...m.deprecated]);
    expect(all).toHaveLength(SEP1_FIELD_TIMELINE.length);
  });

  it('is empty for identical revisions', () => {
    const matrix = checker.compare('2.4.0', '2.4.0');
    expect(matrix.added).toEqual([]);
    expect(matrix.steps).toEqual(['2.4.0']);
  });

  it('puts a reversed range in order and says so', () => {
    const matrix = checker.compare('2.6.0', '2.4.0');
    expect(matrix.reversed).toBe(true);
    expect(matrix.from).toBe('2.4.0');
    expect(matrix.added.map((c) => c.field)).toContain('CURRENCIES[].contract');
  });

  it('rejects malformed and unknown revisions', () => {
    expect(() => checker.compare('2.0', '2.6.0')).toThrow(/MAJOR.MINOR.PATCH/);
    expect(() => checker.compare('2.0.0', '2.6.1')).toThrow(/Unknown SEP-1 revision "2.6.1"/);
  });

  it('renders text and markdown', () => {
    const text = renderMatrixText([
      checker.compare('2.3.0', '2.4.0'),
      checker.compare('2.7.0', '2.6.0'),
    ]);
    expect(text).toContain('SEP-1 2.3.0 -> 2.4.0');
    expect(text).toContain('ANCHOR_QUOTE_SERVER (2.4.0)');
    expect(text).toContain('Deprecated: none');
    expect(text).toContain('(range was reversed)');
    const markdown = renderMatrixMarkdown([
      checker.compare('2.3.0', '2.4.0'),
      checker.compare('2.4.0', '2.5.0'),
    ]);
    expect(markdown).toContain(
      '| 2.3.0 -> 2.4.0 | `DOCUMENTATION.ORG_SUPPORT_EMAIL`<br>`ANCHOR_QUOTE_SERVER` |',
    );
    expect(markdown).toContain('| 2.4.0 -> 2.5.0 | - |');
  });
});

describe('check', () => {
  it('flags forward-version leakage and suggests the exact minimum version', () => {
    const source = 'VERSION="2.0.0"\nANCHOR_QUOTE_SERVER="https://q.example.com"\n';
    const result = checker.check(doc(source));
    expect(result.minimumVersion).toBe('2.4.0');
    expect(result.suggestedVersion).toBe('2.4.0');
    expect(result.effectiveVersion).toBe('2.0.0');
    expect(result.diagnostics).toHaveLength(1);
    expect(result.diagnostics[0]).toMatchObject({
      rule: RULE_FORWARD_LEAK,
      severity: 'warning',
      path: 'ANCHOR_QUOTE_SERVER',
    });
    expect(result.diagnostics[0]?.suggestion).toContain('VERSION="2.4.0"');
  });

  it('takes the highest requirement across table fields and points at the right row', () => {
    const source = [
      'VERSION="2.3.0"',
      '[DOCUMENTATION]',
      'ORG_SUPPORT_EMAIL="a@example.com"',
      '[[CURRENCIES]]',
      'code="A"',
      '[[CURRENCIES]]',
      'code="B"',
      'contract="CA7QYNF7SOWQ3GLR2BGMZEHXAVIRZA4KVWLTJJFC7MGXUA74P7UJVSGZ"',
      '',
    ].join('\n');
    const result = checker.check(doc(source));
    expect(result.minimumVersion).toBe('2.6.0');
    expect(result.suggestedVersion).toBe('2.6.0');
    expect(result.usedFields.map((u) => [u.field, u.path])).toContainEqual([
      'CURRENCIES[].contract',
      'CURRENCIES[1].contract',
    ]);
    expect(result.diagnostics.map((d) => d.path)).toEqual([
      'DOCUMENTATION.ORG_SUPPORT_EMAIL',
      'CURRENCIES[1].contract',
    ]);
  });

  it('is silent when VERSION covers every field in use', () => {
    const result = checker.check(
      doc(
        'VERSION="2.4.0"\nANCHOR_QUOTE_SERVER="https://q.example.com"\nHORIZON_URL="https://h.example.com"\n',
      ),
    );
    expect(result.diagnostics).toEqual([]);
    expect(result.suggestedVersion).toBeUndefined();
    expect(result.minimumVersion).toBe('2.4.0');
  });

  it('treats a patch above a minor as that minor', () => {
    const result = checker.check(
      doc('VERSION="2.4.9"\nANCHOR_QUOTE_SERVER="https://q.example.com"\n'),
    );
    expect(result.effectiveVersion).toBe('2.4.0');
    expect(result.diagnostics).toEqual([]);
  });

  it('flags a field introduced one minor above the declaration', () => {
    const result = checker.check(doc('VERSION="2.5.0"\n[[CURRENCIES]]\ncode="A"\ncontract="C"\n'));
    expect(result.diagnostics.map((d) => d.rule)).toEqual([RULE_FORWARD_LEAK]);
    expect(result.suggestedVersion).toBe('2.6.0');
  });

  it('mentions deprecation only once the declared version has the deprecation', () => {
    const old = checker.check(doc('VERSION="2.2.0"\nAUTH_SERVER="https://a.example.com"\n'));
    expect(old.diagnostics).toEqual([]);
    const current = checker.check(doc('VERSION="2.3.0"\nAUTH_SERVER="https://a.example.com"\n'));
    expect(current.diagnostics.map((d) => d.rule)).toEqual([RULE_DEPRECATED]);
    expect(current.diagnostics[0]?.severity).toBe('info');
  });

  it('does not complain about declaring a newer version than needed', () => {
    const result = checker.check(doc('VERSION="2.7.0"\nNETWORK_PASSPHRASE="x"\n'));
    expect(result.diagnostics).toEqual([]);
    expect(result.suggestedVersion).toBeUndefined();
  });

  it('handles a missing VERSION', () => {
    const result = checker.check(doc('HORIZON_URL="https://h.example.com"\n'));
    expect(result.declaredVersion).toBeUndefined();
    expect(result.effectiveVersion).toBeUndefined();
    expect(result.suggestedVersion).toBe('2.1.0');
    expect(result.diagnostics.map((d) => d.rule)).toEqual([RULE_MISSING]);
  });

  it('handles a non-string or non-semver VERSION', () => {
    for (const source of ['VERSION=2\n', 'VERSION="two"\n', 'VERSION="2.1"\n']) {
      const result = checker.check(doc(`${source}HORIZON_URL="https://h.example.com"\n`));
      expect(result.diagnostics.map((d) => d.rule)).toEqual([RULE_INVALID]);
      expect(result.suggestedVersion).toBe('2.1.0');
    }
    expect(checker.check(doc('VERSION=2\n')).declaredVersion).toBeUndefined();
  });

  it('handles versions older and newer than the known range', () => {
    const old = checker.check(doc('VERSION="1.0.0"\n'));
    expect(old.diagnostics.map((d) => d.rule)).toEqual([RULE_UNKNOWN]);
    expect(old.diagnostics[0]?.severity).toBe('warning');
    expect(old.suggestedVersion).toBe('2.0.0');

    const future = checker.check(doc('VERSION="2.9.0"\nWEB_AUTH_CONTRACT_ID="C"\n'));
    expect(future.diagnostics.map((d) => d.rule)).toContain(RULE_UNKNOWN);
    expect(future.diagnostics.find((d) => d.rule === RULE_UNKNOWN)?.severity).toBe('info');
    expect(future.diagnostics.map((d) => d.rule)).not.toContain(RULE_FORWARD_LEAK);
  });

  it('ignores untracked keys and non-table values', () => {
    const result = checker.check({
      VERSION: '2.0.0',
      MADE_UP: 1,
      DOCUMENTATION: 'not a table',
      CURRENCIES: ['x', { code: 'A' }],
      PRINCIPALS: { name: 'not an array' },
    });
    expect(result.usedFields.map((u) => u.field)).toEqual(['VERSION']);
    expect(result.diagnostics).toEqual([]);
  });

  it('honours severity overrides and "off", and attaches positions', () => {
    const source = 'VERSION="2.0.0"\nHORIZON_URL="https://h.example.com"\n';
    const locate = (path: string) => (path === 'HORIZON_URL' ? { line: 2, column: 1 } : undefined);
    const raised = checker.check(doc(source), {
      locate,
      severities: { [RULE_FORWARD_LEAK]: 'error' },
    });
    expect(raised.diagnostics[0]).toMatchObject({
      severity: 'error',
      position: { line: 2, column: 1 },
    });
    const unlocated = checker.check(doc(source), { locate: () => undefined });
    expect(unlocated.diagnostics[0]?.position).toBeUndefined();
    const off = checker.check(doc(source), { severities: { [RULE_FORWARD_LEAK]: 'off' } });
    expect(off.diagnostics).toEqual([]);
    expect(off.suggestedVersion).toBe('2.1.0');
  });
});

describe('lint integration', () => {
  it('reports forward leakage from the main linter with a position', () => {
    const result = lint('VERSION="2.0.0"\nANCHOR_QUOTE_SERVER="https://q.example.com"\n');
    const leak = result.diagnostics.find((d) => d.rule === 'general/version-forward-leak');
    expect(leak).toBeDefined();
    expect(leak?.position?.line).toBe(2);
    expect(leak?.suggestion).toContain('2.4.0');
  });

  it('does not fire for a file that declares a sufficient version', () => {
    const result = lint('VERSION="2.4.0"\nANCHOR_QUOTE_SERVER="https://q.example.com"\n');
    expect(result.diagnostics.map((d) => d.rule)).not.toContain('general/version-forward-leak');
  });
});

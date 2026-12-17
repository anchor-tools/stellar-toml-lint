import { describe, expect, it } from 'vitest';
import {
  PolicyEffectivenessAnalyzer,
  parseDirectives,
  patternMatches,
  renderDirectives,
  renderProfile,
  renderTrace,
  type ConfigLayer,
} from '../../src/analytics/policyEffectiveness.js';
import { PRESETS } from '../../src/presets.js';
import { allRules } from '../../src/rules/index.js';
import type { Rule } from '../../src/types.js';

const analyzer = new PolicyEffectivenessAnalyzer();
const layer = (
  name: string,
  kind: ConfigLayer['kind'],
  rules: ConfigLayer['rules'],
): ConfigLayer => ({ name, kind, rules });
const byRule = (trace: ReturnType<typeof analyzer.trace>, id: string) =>
  trace.resolutions.find((r) => r.rule === id)!;
const kinds = (trace: ReturnType<typeof analyzer.trace>) =>
  trace.findings.map((f) => `${f.kind}:${f.rule ?? ''}`);

/** Small fake catalog so timing and hit counts are exact. */
function fakeRule(id: string, severity: Rule['severity'], run: Rule['run']): Rule {
  return { id, category: 'general', severity, description: id, run };
}

describe('config precedence', () => {
  it('resolves a rule to its built-in severity when no layer mentions it', () => {
    const trace = analyzer.trace([]);
    const r = byRule(trace, 'general/version');
    expect(r).toMatchObject({ effective: 'warning', decidedBy: 'builtin', settings: [] });
    expect(trace.findings).toEqual([]);
    expect(trace.effective).toEqual({});
    expect(trace.resolutions).toHaveLength(allRules.length);
  });

  it('lets a higher layer win and records every layer that spoke', () => {
    const trace = analyzer.trace([
      layer('preset:validator', 'preset', { 'general/version': 'error' }),
      layer('.stellartomlrc.json', 'config', { 'general/version': 'info' }),
      layer('command line', 'cli', { 'general/version': 'warning' }),
    ]);
    const r = byRule(trace, 'general/version');
    expect(r.effective).toBe('warning');
    expect(r.decidedBy).toBe('command line');
    expect(r.settings.map((s) => `${s.layer}=${s.setting}`)).toEqual([
      'preset:validator=error',
      '.stellartomlrc.json=info',
      'command line=warning',
    ]);
    // warning is the built-in level, so only the overrides above it are interesting
    expect(trace.effective).toEqual({});
  });

  it('reports the effective overrides that differ from the built-in severity', () => {
    const trace = analyzer.trace([
      layer('config', 'config', { 'general/version': 'error', 'general/https-endpoints': 'off' }),
    ]);
    expect(trace.effective).toEqual({
      'general/version': 'error',
      'general/https-endpoints': 'off',
    });
  });
});

describe('shadowed and silenced rules', () => {
  it('flags a config that turns off a critical rule a preset made an error', () => {
    const trace = analyzer.trace([
      layer('preset:anchor-sep24', 'preset', { 'security/secret-stellar-seed': 'error' }),
      layer('.stellartomlrc.json', 'config', { 'security/secret-stellar-seed': 'off' }),
    ]);
    const finding = trace.findings.find((f) => f.kind === 'silenced-critical')!;
    expect(finding.severity).toBe('error');
    expect(finding.rule).toBe('security/secret-stellar-seed');
    expect(finding.layer).toBe('.stellartomlrc.json');
    expect(finding.message).toContain('turns off security/secret-stellar-seed');
    expect(finding.message).toContain('a critical check is silently weakened');
    expect(trace.findings.map((f) => f.kind)).toContain('redundant-setting');
  });

  it('finds no unknown rule id in any shipped preset', () => {
    for (const [name, preset] of Object.entries(PRESETS)) {
      const trace = analyzer.trace([layer(`preset:${name}`, 'preset', preset.rules)]);
      expect(trace.findings.filter((f) => f.kind === 'unknown-rule')).toEqual([]);
    }
  });

  it('treats a security-category rule as critical even when only the built-in made it an error', () => {
    const trace = analyzer.trace([
      layer('config', 'config', { 'security/secret-aws-access-key': 'off' }),
    ]);
    const finding = trace.findings.find((f) => f.rule === 'security/secret-aws-access-key')!;
    expect(finding.kind).toBe('silenced-critical');
    expect(finding.message).toContain('which builtin made error');
  });

  it('reports a lowered severity on an ordinary rule as a warning, not an error', () => {
    const trace = analyzer.trace([
      layer('preset', 'preset', { 'general/version': 'error' }),
      layer('config', 'config', { 'general/version': 'info' }),
    ]);
    const finding = trace.findings.find((f) => f.kind === 'severity-lowered')!;
    expect(finding).toMatchObject({ severity: 'warning', rule: 'general/version' });
    expect(finding.message).toContain('lowers to info');
    expect(kinds(trace)).not.toContain('silenced-critical:general/version');
  });

  it('honours extra critical rule ids', () => {
    const custom = new PolicyEffectivenessAnalyzer({ criticalRules: ['general/version'] });
    const trace = custom.trace([
      layer('preset', 'preset', { 'general/version': 'error' }),
      layer('config', 'config', { 'general/version': 'off' }),
    ]);
    expect(trace.findings.some((f) => f.kind === 'silenced-critical')).toBe(true);
  });

  it('does not flag raising a severity', () => {
    const trace = analyzer.trace([layer('config', 'config', { 'general/version': 'error' })]);
    expect(trace.findings).toEqual([]);
  });

  it('reports a setting that changes nothing, and one that a later layer overrides', () => {
    const trace = analyzer.trace([
      layer('preset', 'preset', { 'general/version': 'warning' }),
      layer('config', 'config', { 'general/unknown-field': 'off' }),
      layer('cli', 'cli', { 'general/unknown-field': 'warning' }),
    ]);
    const redundant = trace.findings.find((f) => f.kind === 'redundant-setting')!;
    expect(redundant.rule).toBe('general/version');
    expect(redundant.message).toContain('can be removed');
    const shadowed = trace.findings.find((f) => f.kind === 'shadowed-setting')!;
    expect(shadowed).toMatchObject({ rule: 'general/unknown-field', layer: 'config' });
    expect(shadowed.message).toContain('but cli overrides it to warning');
  });

  it('flags a rule id that does not exist, naming the layer', () => {
    const trace = analyzer.trace([
      layer('.stellartomlrc.json', 'config', { 'general/versoin': 'off' }),
    ]);
    expect(trace.findings).toEqual([
      expect.objectContaining({
        kind: 'unknown-rule',
        severity: 'warning',
        rule: 'general/versoin',
        layer: '.stellartomlrc.json',
      }),
    ]);
    expect(trace.effective).toEqual({});
  });
});

describe('custom policy packs', () => {
  it('flags a policy rule that reuses a built-in id, as an error for a security rule', () => {
    const trace = analyzer.trace(
      [],
      [
        {
          name: 'acme',
          rules: [
            { id: 'security/secret-stellar-seed', severity: 'info' },
            { id: 'general/version', severity: 'info' },
          ],
        },
      ],
    );
    const secret = trace.findings.find((f) => f.rule === 'security/secret-stellar-seed')!;
    expect(secret).toMatchObject({ kind: 'policy-shadows-builtin', severity: 'error' });
    expect(secret.message).toContain('can mask a security check');
    const version = trace.findings.find((f) => f.rule === 'general/version')!;
    expect(version).toMatchObject({ kind: 'policy-shadows-builtin', severity: 'warning' });
    expect(version.message).not.toContain('mask');
  });

  it('flags the same rule id in two policy packs, once per extra pack', () => {
    const trace = analyzer.trace(
      [],
      [
        { name: 'one', rules: [{ id: 'acme/x', severity: 'error' }] },
        { name: 'two', rules: [{ id: 'acme/x', severity: 'warning' }] },
        { name: 'three', rules: [{ id: 'acme/y', severity: 'warning' }] },
      ],
    );
    expect(trace.findings).toEqual([
      expect.objectContaining({ kind: 'policy-duplicate-id', rule: 'acme/x', layer: 'two' }),
    ]);
  });

  it('accepts distinct policy ids and a pack that repeats its own id', () => {
    const trace = analyzer.trace(
      [],
      [
        {
          name: 'one',
          rules: [
            { id: 'acme/x', severity: 'error' },
            { id: 'acme/x', severity: 'error' },
          ],
        },
      ],
    );
    expect(trace.findings).toEqual([]);
  });
});

describe('directive parsing', () => {
  it('reads each directive kind with its rules and scope', () => {
    const source = [
      '# stellar-toml-lint-disable-next-line general/version, general/unknown-field',
      'VERSION = "2.0.0"',
      'ACCOUNTS = ["x"] # stellar-toml-lint-disable-line general/accounts -- legacy',
      '# stellar-toml-lint-disable security/secret-high-entropy',
      'A = 1',
      '# stellar-toml-lint-enable security/secret-high-entropy',
      'B = 2',
      '# stellar-toml-lint-disable',
    ].join('\n');
    const d = parseDirectives(source);
    expect(d.map((x) => [x.kind, x.line, x.startLine, x.endLine])).toEqual([
      ['disable-next-line', 1, 2, 2],
      ['disable-line', 3, 3, 3],
      ['disable', 4, 4, 6],
      ['enable', 6, 6, 5],
      ['disable', 8, 8, 8],
    ]);
    expect(d[0]!.patterns).toEqual(['general/version', 'general/unknown-field']);
    expect(d[1]!.patterns).toEqual(['general/accounts']);
    expect(d[1]!.column).toBe(20);
    expect(d[4]!.patterns).toEqual([]);
  });

  it('keeps a block disable open when the enable names other rules', () => {
    const d = parseDirectives(
      '# stellar-toml-lint-disable a/x, a/y\nX = 1\n# stellar-toml-lint-enable a/x\nY = 2\n',
    );
    expect(d[0]!.endLine).toBe(5);
    const closed = parseDirectives(
      '# stellar-toml-lint-disable a/x\nX = 1\n# stellar-toml-lint-enable\nY = 2\n',
    );
    expect(closed[0]!.endLine).toBe(3);
  });

  it('ignores a # inside a TOML string or a multi-line string', () => {
    const source = [
      'A = "not # stellar-toml-lint-disable a/x"',
      "B = 'not # stellar-toml-lint-disable a/x'",
      'C = "escaped \\" # stellar-toml-lint-disable a/x"',
      'D = """',
      '# stellar-toml-lint-disable a/x',
      '"""',
      "E = '''",
      '# stellar-toml-lint-disable a/x',
      "''' # stellar-toml-lint-disable-line real/one",
      'F = "unterminated',
      "G = 'unterminated",
      'H = 1 # not a directive',
    ].join('\n');
    expect(parseDirectives(source).map((d) => [d.kind, d.line])).toEqual([['disable-line', 9]]);
  });

  it('reads a one-line multi-line string and a comment after it', () => {
    expect(
      parseDirectives('A = """one line""" # stellar-toml-lint-disable-line a/x').map((d) => d.kind),
    ).toEqual(['disable-line']);
  });

  it('matches exact ids, categories and the wildcard', () => {
    expect(patternMatches('*', 'general/version')).toBe(true);
    expect(patternMatches('general/*', 'general/version')).toBe(true);
    expect(patternMatches('general/*', 'security/secret-stellar-seed')).toBe(false);
    expect(patternMatches('general/version', 'general/version')).toBe(true);
    expect(patternMatches('general/version', 'general/versions')).toBe(false);
  });
});

describe('unused and broad directives', () => {
  // The file has a missing-VERSION style finding on a known line, so usage can be checked exactly.
  const source = [
    'NETWORK_PASSPHRASE = "Test SDF Network ; September 2015"',
    'TRANSFER_SERVER = "http://anchor.example.org"', // general/https-endpoints fires here (line 2)
  ].join('\n');

  const analyze = (text: string, rules = {}) =>
    analyzer.analyzeDirectives(text, { file: 'a.toml', rules });

  it('keeps a directive that suppresses a real finding', () => {
    const text = [
      'NETWORK_PASSPHRASE = "Test SDF Network ; September 2015"',
      '# stellar-toml-lint-disable-next-line general/https-endpoints',
      'TRANSFER_SERVER = "http://anchor.example.org"',
    ].join('\n');
    const { directives, findings } = analyze(text);
    expect(directives[0]!.usage).toEqual([{ pattern: 'general/https-endpoints', hits: 1 }]);
    expect(findings.filter((f) => f.kind === 'unused-disable')).toEqual([]);
  });

  it('reports an unused directive with its exact file, line and column', () => {
    const text = `${source}\n# stellar-toml-lint-disable-next-line general/version\nA = 1\n`;
    const { findings, directives } = analyze(text);
    const unused = findings.find((f) => f.kind === 'unused-disable')!;
    expect(unused.severity).toBe('warning');
    expect(unused.rule).toBe('general/version');
    expect(unused.message).toContain('a.toml:3:3');
    expect(unused.message).toContain('reports nothing on lines 4-4');
    expect(directives[0]!.location).toBe('a.toml:3:3');
  });

  it('reports a directive on the wrong line as unused even though the rule fires elsewhere', () => {
    const text = `# stellar-toml-lint-disable-line general/https-endpoints\n${source}`;
    expect(analyze(text).findings.some((f) => f.kind === 'unused-disable')).toBe(true);
  });

  it('reports each unused rule of a multi-rule directive separately', () => {
    const text = `${source}\n# stellar-toml-lint-disable-line general/version, general/https-endpoints, general/accounts\n`;
    const unused = analyze(text)
      .findings.filter((f) => f.kind === 'unused-disable')
      .map((f) => f.rule);
    expect(unused).toEqual(['general/version', 'general/https-endpoints', 'general/accounts']);
  });

  it('covers a position-less finding only with a block disable', () => {
    const missing = 'NETWORK_PASSPHRASE = "Test SDF Network ; September 2015"\n';
    const block = analyze(`# stellar-toml-lint-disable documentation/present\n${missing}`);
    expect(block.directives[0]!.usage[0]!.hits).toBe(1);
    const next = analyze(`# stellar-toml-lint-disable-next-line documentation/present\n${missing}`);
    expect(next.directives[0]!.usage[0]!.hits).toBe(0);
  });

  it('flags a wildcard directive as broad, whether or not it is used', () => {
    const text = `# stellar-toml-lint-disable\n${source}`;
    const { findings } = analyze(text);
    const broad = findings.find((f) => f.kind === 'broad-wildcard')!;
    expect(broad.severity).toBe('warning');
    expect(broad.message).toContain('a.toml:1:3');
    expect(broad.message).toContain('every rule');
    expect(findings.some((f) => f.kind === 'unused-disable')).toBe(false);
    const star = analyze('# stellar-toml-lint-disable-line *\nA = 1\n').findings;
    expect(star.map((f) => f.kind)).toEqual(
      expect.arrayContaining(['broad-wildcard', 'unused-disable']),
    );
    expect(star.find((f) => f.kind === 'unused-disable')!.message).toContain(
      'no rule reports anything',
    );
  });

  it('flags a category wildcard as broad but only informational', () => {
    const { findings } = analyze(`# stellar-toml-lint-disable general/*\n${source}`);
    const broad = findings.find((f) => f.kind === 'broad-category')!;
    expect(broad.severity).toBe('info');
    expect(broad.message).toContain('general/*');
  });

  it('flags an unknown rule name in a directive', () => {
    const { findings } = analyze('# stellar-toml-lint-disable-line general/versoin\nA = 1\n');
    expect(findings.find((f) => f.kind === 'unknown-directive-rule')).toMatchObject({
      severity: 'warning',
      rule: 'general/versoin',
    });
  });

  it('flags a directive for a rule the configuration already turns off', () => {
    const text = `# stellar-toml-lint-disable-next-line general/https-endpoints\n${source}`;
    const { findings } = analyze(text, { 'general/https-endpoints': 'off' });
    expect(findings.map((f) => f.kind)).toEqual(
      expect.arrayContaining(['redundant-disable', 'unused-disable']),
    );
  });

  it('uses the default file name and no rules when none are given', () => {
    const { directives } = analyzer.analyzeDirectives(
      '# stellar-toml-lint-disable-line general/version\n',
    );
    expect(directives[0]!.location).toBe('stellar.toml:1:3');
  });

  it('finds nothing in a file with no directives', () => {
    expect(analyze(source)).toEqual({ directives: [], findings: [] });
  });
});

describe('rule profiling', () => {
  const rules: Rule[] = [
    fakeRule('t/fast', 'warning', (ctx) => {
      if ('A' in ctx.doc)
        ctx.report({
          rule: 't/fast',
          severity: 'warning',
          category: 'general',
          message: 'a',
          path: 'A',
        });
    }),
    fakeRule('t/twin', 'warning', (ctx) => {
      if ('A' in ctx.doc)
        ctx.report({
          rule: 't/twin',
          severity: 'warning',
          category: 'general',
          message: 'a',
          path: 'A',
        });
    }),
    fakeRule('t/never', 'warning', () => undefined),
    fakeRule('t/slow', 'warning', (ctx) => {
      if ('B' in ctx.doc)
        ctx.report({
          rule: 't/slow',
          severity: 'warning',
          category: 'general',
          message: 'b',
          path: 'B',
        });
    }),
    fakeRule('t/crash', 'warning', () => {
      throw new Error('boom');
    }),
  ];
  const profiler = new PolicyEffectivenessAnalyzer({ rules });
  const files = [
    { name: 'one.toml', source: 'A = 1\n' },
    { name: 'two.toml', source: 'A = 2\nB = 3\n' },
    { name: 'bad.toml', source: 'A = = =\n' },
  ];

  it('counts hits, files with hits and runs per rule, and skips invalid TOML', () => {
    const report = profiler.profile(files, {
      now: (() => {
        let t = 0;
        return () => (t += 1);
      })(),
    });
    expect(report.files).toBe(2);
    expect(report.skipped).toEqual(['bad.toml']);
    const get = (id: string) => report.rules.find((r) => r.rule === id)!;
    expect(get('t/fast')).toMatchObject({ runs: 2, hits: 2, filesWithHits: 2, neverFired: false });
    expect(get('t/slow')).toMatchObject({ runs: 2, hits: 1, filesWithHits: 1 });
    expect(get('t/never')).toMatchObject({ runs: 2, hits: 0, neverFired: true });
    expect(get('t/crash')).toMatchObject({ runs: 2, hits: 0 });
  });

  it('finds rules that report exactly the same locations', () => {
    const report = profiler.profile(files);
    expect(report.rules.find((r) => r.rule === 't/fast')!.redundantWith).toEqual(['t/twin']);
    expect(report.rules.find((r) => r.rule === 't/twin')!.redundantWith).toEqual(['t/fast']);
    expect(report.rules.find((r) => r.rule === 't/slow')!.redundantWith).toEqual([]);
    expect(report.rules.find((r) => r.rule === 't/never')!.redundantWith).toEqual([]);
  });

  it('measures time per rule with the injected clock, flags slow ones and sorts by cost', () => {
    let clock = 0;
    const timed = fakeRules((ms) => (clock += ms));
    const report = timed.analyzer.profile(files, { now: () => clock, slowMs: 5 });
    const slow = report.rules.find((r) => r.rule === 't/slow')!;
    expect(slow.slow).toBe(true);
    expect(slow.meanMs).toBeGreaterThanOrEqual(5);
    expect(report.rules.find((r) => r.rule === 't/fast')!.slow).toBe(false);
    expect(report.rules[0]!.rule).toBe('t/slow');
    expect(slow.sharePercent).toBeGreaterThan(50);
    expect(report.rules.reduce((sum, r) => sum + r.sharePercent, 0)).toBeCloseTo(100, 5);
    expect(report.totalMs).toBeGreaterThan(0);
    expect(slow.maxMs).toBeGreaterThanOrEqual(slow.meanMs);
  });

  it('never reports a negative time when the clock steps backwards', () => {
    let calls = 0;
    const report = profiler.profile(files, { now: () => (calls++ % 2 === 0 ? 100 : 50) });
    expect(report.rules.every((r) => r.totalMs >= 0)).toBe(true);
  });

  it('skips rules that the overrides turn off, and reports zero share with no rule time', () => {
    const report = profiler.profile(files, { rules: { 't/fast': 'off' }, now: () => 0 });
    expect(report.rules.map((r) => r.rule)).not.toContain('t/fast');
    expect(report.rules.every((r) => r.sharePercent === 0)).toBe(true);
  });

  it('profiles the built-in catalog over a real file', () => {
    const real = new PolicyEffectivenessAnalyzer().profile([
      { name: 'a.toml', source: 'VERSION = "2.0.0"\n' },
    ]);
    expect(real.rules).toHaveLength(allRules.length);
    expect(real.rules.some((r) => r.hits > 0)).toBe(true);
  });

  it('handles an empty corpus', () => {
    const report = profiler.profile([]);
    expect(report).toMatchObject({ files: 0, skipped: [], totalMs: 0 });
    expect(
      report.rules.every((r) => r.runs === 0 && !r.neverFired && !r.slow && r.meanMs === 0),
    ).toBe(true);
  });

  function fakeRules(advance: (ms: number) => void) {
    const wrapped = rules.map((r) =>
      fakeRule(r.id, r.severity, (ctx) => {
        advance(r.id === 't/slow' ? 10 : 1);
        r.run(ctx);
      }),
    );
    return { analyzer: new PolicyEffectivenessAnalyzer({ rules: wrapped }) };
  }
});

describe('profiling details', () => {
  it('gives rules the position lookup, and counts findings that carry no path or position', () => {
    const located = fakeRule('t/located', 'warning', (ctx) => {
      const position = ctx.locate('A');
      if (position !== undefined) {
        ctx.report({
          rule: 't/located',
          severity: 'warning',
          category: 'general',
          message: 'm',
          path: 'A',
          position,
        });
      }
    });
    const bare = fakeRule('t/bare', 'warning', (ctx) =>
      ctx.report({ rule: 't/bare', severity: 'warning', category: 'general', message: 'm' }),
    );
    const profile = new PolicyEffectivenessAnalyzer({ rules: [located, bare] }).profile([
      { name: 'x.toml', source: 'A = 1\n' },
    ]);
    expect(profile.rules.find((r) => r.rule === 't/located')!.hits).toBe(1);
    expect(profile.rules.find((r) => r.rule === 't/bare')!.hits).toBe(1);
  });

  it('prints a plain row for a rule that fires, is quick and has no twin', () => {
    const only = fakeRule('t/only', 'warning', (ctx) =>
      ctx.report({
        rule: 't/only',
        severity: 'warning',
        category: 'general',
        message: 'm',
        path: 'A',
      }),
    );
    const out = renderProfile(
      new PolicyEffectivenessAnalyzer({ rules: [only] }).profile(
        [{ name: 'x.toml', source: 'A = 1\n' }],
        { now: () => 0 },
      ),
    );
    const row = out.split('\n').find((l) => l.includes('t/only'))!;
    expect(row).not.toContain('(');
  });
});

describe('rendering', () => {
  it('renders the trace, directives and profile as text', () => {
    const trace = analyzer.trace([
      layer('preset:anchor-sep24', 'preset', { 'security/secret-stellar-seed': 'error' }),
      layer('config', 'config', { 'security/secret-stellar-seed': 'off' }),
    ]);
    const text = renderTrace(trace);
    expect(text).toContain('Rule configuration trace');
    expect(text).toContain(
      'security/secret-stellar-seed: error -> preset:anchor-sep24=error -> config=off => off',
    );
    expect(text).toContain('[error]');
    expect(renderTrace(analyzer.trace([]))).toContain(
      '0 rule(s) are set by a layer; 0 finding(s).',
    );

    const none = renderDirectives([], []);
    expect(none).toContain('none found');
    const { directives, findings } = analyzer.analyzeDirectives(
      '# stellar-toml-lint-disable-line general/version\nA = 1\n',
      { file: 'f.toml' },
    );
    const shown = renderDirectives(directives, findings);
    expect(shown).toContain('f.toml:1:3  disable-line  general/version (0)');
    expect(shown).toContain('unused disable-line directive');

    const profile = new PolicyEffectivenessAnalyzer({
      rules: [
        fakeRule('t/a', 'warning', () => undefined),
        fakeRule('t/b', 'warning', (ctx) =>
          ctx.report({
            rule: 't/b',
            severity: 'warning',
            category: 'general',
            message: 'm',
            path: 'A',
          }),
        ),
      ],
    }).profile(
      [
        { name: 'x.toml', source: 'A = 1\n' },
        { name: 'y.toml', source: 'A = =\n' },
      ],
      { slowMs: 0 },
    );
    const out = renderProfile(profile);
    expect(out).toContain('1 file(s)');
    expect(out).toContain('skipped (invalid TOML): y.toml');
    expect(out).toContain('t/a');
    expect(out).toContain('never fired');
    expect(out).toContain('SLOW');
    const twins = new PolicyEffectivenessAnalyzer({
      rules: [
        fakeRule('t/c', 'warning', (ctx) =>
          ctx.report({
            rule: 't/c',
            severity: 'warning',
            category: 'general',
            message: 'm',
            path: 'A',
          }),
        ),
        fakeRule('t/d', 'warning', (ctx) =>
          ctx.report({
            rule: 't/d',
            severity: 'warning',
            category: 'general',
            message: 'm',
            path: 'A',
          }),
        ),
      ],
    }).profile([{ name: 'x.toml', source: 'A = 1\n' }]);
    expect(renderProfile(twins)).toContain('same as t/d');
    expect(renderProfile({ files: 0, skipped: [], totalMs: 0, rules: [] })).not.toContain(
      'skipped',
    );
  });
});

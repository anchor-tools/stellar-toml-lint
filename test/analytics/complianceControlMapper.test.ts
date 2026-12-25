import { describe, expect, it } from 'vitest';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import {
  CONTROL_MAPPINGS,
  ComplianceControlMapper,
  FRAMEWORKS,
  FRAMEWORK_LABEL,
  parseFrameworks,
  renderCompliancePacket,
  rollUp,
  sha256Hex,
  type ComplianceInput,
  type ControlMapping,
  type EvidenceItem,
} from '../../src/analytics/complianceControlMapper.js';
import { allRules } from '../../src/rules/index.js';
import { lint } from '../../src/lint.js';

const mapper = new ComplianceControlMapper({ rules: allRules });
const ARTIFACT = { name: 'report.json', sha256: sha256Hex('report') };
const AT = '2026-12-17T10:00:00.000Z';
const build = (input: ComplianceInput, frameworks = [...FRAMEWORKS]) =>
  mapper.build(input, { frameworks, artifact: ARTIFACT, generatedAt: AT });
const verdict = (input: ComplianceInput, control: string) =>
  build(input).verdicts.find((v) => v.control === control)!;

describe('the registry', () => {
  it('maps every control to rules and checks that exist in the codebase', () => {
    const ruleIds = new Set(allRules.map((r) => r.id));
    const cli = readFileSync(fileURLToPath(new URL('../../src/cli.ts', import.meta.url)), 'utf8');
    for (const m of CONTROL_MAPPINGS) {
      for (const id of m.rules)
        expect(ruleIds.has(id), `${m.control}: unknown rule ${id}`).toBe(true);
      for (const check of m.checks) {
        const known = cli.includes(`'${check}'`) || cli.includes(`'--${check}'`);
        expect(known, `${m.control}: ${check} is not a CLI command or flag`).toBe(true);
      }
    }
  });

  it('covers all three frameworks with unique control ids and no empty controls', () => {
    for (const framework of FRAMEWORKS) {
      const mine = CONTROL_MAPPINGS.filter((m) => m.framework === framework);
      expect(mine.length).toBeGreaterThanOrEqual(5);
      expect(new Set(mine.map((m) => m.control)).size).toBe(mine.length);
    }
    for (const m of CONTROL_MAPPINGS) {
      expect(m.rules.length + m.checks.length).toBeGreaterThan(0);
      expect(m.title).not.toBe('');
    }
  });

  it('uses the published control id formats', () => {
    const pattern: Record<string, RegExp> = {
      soc2: /^CC\d\.\d$/,
      iso27001: /^A\.\d+\.\d+$/,
      'nist-csf': /^[A-Z]{2}\.[A-Z]{2}-\d{2}$/,
    };
    for (const m of CONTROL_MAPPINGS) expect(m.control).toMatch(pattern[m.framework]!);
  });

  it('includes the controls the issue names', () => {
    const ids = CONTROL_MAPPINGS.map((m) => `${m.framework}:${m.control}`);
    expect(ids).toEqual(
      expect.arrayContaining(['soc2:CC6.1', 'iso27001:A.8.24', 'nist-csf:PR.DS-02']),
    );
  });
});

describe('verdicts', () => {
  const clean: ComplianceInput = { diagnostics: [] };

  it('passes a control whose rules are clean and whose checks passed', () => {
    const v = verdict(
      {
        ...clean,
        checks: [
          { id: 'audit-ciphers', status: 'pass' },
          { id: 'audit-hsts', status: 'pass' },
        ],
      },
      'PR.DS-02',
    );
    expect(v.status).toBe('pass');
    expect(v.evidence.filter((e) => e.kind === 'check').map((e) => e.status)).toEqual([
      'pass',
      'pass',
    ]);
  });

  it('fails on an error from a mapped rule, and cites its location', () => {
    const input: ComplianceInput = {
      file: 'a.toml',
      diagnostics: [
        {
          rule: 'security/secret-stellar-seed',
          severity: 'error',
          position: { line: 4, column: 9 },
        },
      ],
      checks: [{ id: 'audit-key-separation', status: 'pass' }],
    };
    const v = verdict(input, 'CC6.1');
    expect(v.status).toBe('fail');
    const item = v.evidence.find((e) => e.id === 'security/secret-stellar-seed')!;
    expect(item).toMatchObject({
      kind: 'rule',
      status: 'fail',
      count: 1,
      locations: ['a.toml:4:9'],
    });
  });

  it('fails when a mapped audit check failed, even with clean rules', () => {
    const v = verdict(
      { ...clean, checks: [{ id: 'audit-ciphers', status: 'fail', detail: 'TLS 1.0 offered' }] },
      'A.8.24',
    );
    expect(v.status).toBe('fail');
    expect(v.evidence.find((e) => e.id === 'audit-ciphers')).toMatchObject({
      detail: 'TLS 1.0 offered',
    });
  });

  it('is partial when a rule only warned', () => {
    const v = verdict({ diagnostics: [{ rule: 'general/version', severity: 'warning' }] }, 'A.8.9');
    expect(v.status).toBe('partial');
  });

  it('is partial when some mapped checks were not supplied', () => {
    const v = verdict({ ...clean, checks: [{ id: 'audit-ciphers', status: 'pass' }] }, 'CC6.7');
    expect(v.status).toBe('partial');
    expect(v.evidence.find((e) => e.id === 'audit-hsts')?.status).toBe('not-run');
  });

  it('records a location-less finding by file name, and a check timestamp', () => {
    const input: ComplianceInput = {
      file: 'x.toml',
      diagnostics: [{ rule: 'general/version', severity: 'warning' }],
      checks: [{ id: 'detect-drift', status: 'warning', timestamp: AT }],
    };
    expect(verdict(input, 'A.8.9').evidence[0]!.locations).toEqual(['x.toml']);
    expect(verdict(input, 'CC7.1').evidence.find((e) => e.id === 'detect-drift')).toMatchObject({
      status: 'warning',
      timestamp: AT,
    });
    expect(verdict(input, 'CC7.1').status).toBe('partial');
  });

  it('uses stellar.toml as the file name when none is given', () => {
    const v = verdict(
      {
        diagnostics: [
          { rule: 'general/version', severity: 'warning', position: { line: 1, column: 1 } },
        ],
      },
      'A.8.9',
    );
    expect(v.evidence[0]!.locations).toEqual(['stellar.toml:1:1']);
  });

  it('is not-applicable when a control rests only on checks and none ran', () => {
    const onlyChecks: ControlMapping = {
      framework: 'soc2',
      control: 'X1',
      title: 't',
      rules: [],
      checks: ['audit-hsts'],
    };
    expect(mapper.evaluate(onlyChecks, clean).status).toBe('not-applicable');
  });

  it('rolls evidence up in order: fail, partial, pass, not-applicable', () => {
    const item = (status: EvidenceItem['status']): EvidenceItem => ({
      kind: 'rule',
      id: 'r',
      status,
      count: 0,
      locations: [],
    });
    expect(rollUp([])).toBe('not-applicable');
    expect(rollUp([item('not-run')])).toBe('not-applicable');
    expect(rollUp([item('pass'), item('fail'), item('warning')])).toBe('fail');
    expect(rollUp([item('pass'), item('warning')])).toBe('partial');
    expect(rollUp([item('pass'), item('not-run')])).toBe('partial');
    expect(rollUp([item('pass'), item('pass')])).toBe('pass');
  });

  it('gives a real lint report a verdict for every control', () => {
    const report = lint('VERSION = "2.0.0"\nTRANSFER_SERVER = "http://anchor.example.org"\n');
    const packet = build({ file: 'stellar.toml', diagnostics: report.diagnostics });
    expect(packet.verdicts).toHaveLength(CONTROL_MAPPINGS.length);
    expect(packet.verdicts.find((v) => v.control === 'A.8.20')?.status).toBe('fail');
    const total = Object.values(packet.summary).reduce((a, b) => a + b, 0);
    expect(total).toBe(packet.verdicts.length);
  });
});

describe('packets', () => {
  it('filters by framework and keeps the artifact and timestamp', () => {
    const packet = build({ diagnostics: [] }, ['soc2']);
    expect(packet.frameworks).toEqual(['soc2']);
    expect(new Set(packet.verdicts.map((v) => v.framework))).toEqual(new Set(['soc2']));
    expect(packet.artifact).toEqual(ARTIFACT);
    expect(packet.generatedAt).toBe(AT);
  });

  it('builds a combined multi-framework packet by default', () => {
    const packet = mapper.build({ diagnostics: [] }, { artifact: ARTIFACT, generatedAt: AT });
    expect(packet.frameworks).toEqual([...FRAMEWORKS]);
    expect(new Set(packet.verdicts.map((v) => v.framework))).toEqual(new Set(FRAMEWORKS));
  });

  it('is deterministic for the same input', () => {
    const input: ComplianceInput = {
      diagnostics: [{ rule: 'general/version', severity: 'warning' }],
    };
    expect(build(input)).toEqual(build(input));
  });

  it('hashes artifacts with SHA-256', () => {
    expect(sha256Hex('abc')).toBe(
      'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad',
    );
    expect(sha256Hex(new Uint8Array([97, 98, 99]))).toBe(sha256Hex('abc'));
  });
});

describe('traceability', () => {
  it('flags a custom rule id that no mapping covers, and ignores mapped and built-in ones', () => {
    const unmapped = mapper.findUnmapped({
      diagnostics: [
        { rule: 'acme/custom-firewall', severity: 'error' },
        { rule: 'general/version', severity: 'warning' },
        { rule: 'general/unknown-field', severity: 'info' },
      ],
    });
    expect(unmapped.custom).toEqual(['acme/custom-firewall']);
  });

  it('lets an extra mapping cover a custom rule', () => {
    const extra: ControlMapping = {
      framework: 'soc2',
      control: 'CC9.9',
      title: 'Acme',
      rules: ['acme/custom-firewall'],
      checks: [],
    };
    const custom = new ComplianceControlMapper({ rules: allRules, extraMappings: [extra] });
    const input: ComplianceInput = {
      diagnostics: [{ rule: 'acme/custom-firewall', severity: 'error' }],
    };
    expect(custom.findUnmapped(input).custom).toEqual([]);
    expect(custom.evaluate(extra, input).status).toBe('fail');
    expect(custom.mappingsFor(['soc2']).map((m) => m.control)).toContain('CC9.9');
  });

  it('includes declared rule ids, and reports built-in security rules without a mapping', () => {
    const security = [
      { id: 'security/new-check', category: 'security' as const },
      { id: 'general/other', category: 'general' as const },
    ];
    const custom = new ComplianceControlMapper({ rules: security });
    const unmapped = custom.findUnmapped({ diagnostics: [] }, ['acme/declared']);
    expect(unmapped.custom).toEqual(['acme/declared']);
    expect(unmapped.builtinSecurity).toEqual(['security/new-check']);
  });

  it('surfaces built-in security rules added after the control registry', () => {
    expect(mapper.findUnmapped({ diagnostics: [] }).builtinSecurity).toContain(
      'multitoken/amount-overflow',
    );
  });

  it('puts unmapped rules in the packet and the Markdown', () => {
    const packet = build({ diagnostics: [{ rule: 'acme/custom-firewall', severity: 'error' }] });
    expect(packet.unmapped.custom).toEqual(['acme/custom-firewall']);
    expect(renderCompliancePacket(packet)).toContain('`acme/custom-firewall` (custom rule)');
  });
});

describe('parseFrameworks', () => {
  it('accepts one framework, a list, and all', () => {
    expect(parseFrameworks('soc2')).toEqual(['soc2']);
    expect(parseFrameworks('iso27001, nist-csf,iso27001')).toEqual(['iso27001', 'nist-csf']);
    expect(parseFrameworks('all')).toEqual([...FRAMEWORKS]);
  });

  it('rejects an unknown framework by name', () => {
    expect(() => parseFrameworks('hipaa')).toThrow(/Unknown framework "hipaa"/);
    expect(() => parseFrameworks('soc2,')).toThrow(/Unknown framework ""/);
  });
});

describe('Markdown evidence packet', () => {
  const packet = build({
    file: 'a|b.toml',
    diagnostics: [
      { rule: 'security/secret-stellar-seed', severity: 'error', position: { line: 2, column: 1 } },
    ],
    checks: [{ id: 'audit-ciphers', status: 'pass', detail: 'only TLS 1.3 | ok\nline two' }],
  });
  const text = renderCompliancePacket(packet);

  it('states the artifact hash, timestamp and every framework', () => {
    expect(text).toContain(`Artifact SHA-256: \`${ARTIFACT.sha256}\``);
    expect(text).toContain(`Generated: ${AT}`);
    for (const f of FRAMEWORKS) expect(text).toContain(`## ${FRAMEWORK_LABEL[f]}`);
  });

  it('shows status badges, a summary and control sections', () => {
    expect(text).toContain('❌ FAIL');
    expect(text).toContain('✅ PASS');
    expect(text).toContain('⚠️ PARTIAL');
    expect(text).toMatch(/\| Pass \| Fail \| Partial \| N\/A \|/);
    expect(text).toContain('### CC6.1 ❌ FAIL');
  });

  it('lists evidence with locations, and escapes table separators', () => {
    expect(text).toContain('a\\|b.toml:2:1');
    expect(text).toContain('only TLS 1.3 \\| ok line two');
  });

  it('renders the N/A badge and skips frameworks with no controls', () => {
    const onlyChecks: ControlMapping = {
      framework: 'soc2',
      control: 'X1',
      title: 'only checks',
      rules: [],
      checks: ['audit-hsts'],
    };
    const custom = new ComplianceControlMapper({ rules: allRules, extraMappings: [onlyChecks] });
    const small = custom.build(
      { diagnostics: [] },
      { frameworks: ['soc2'], artifact: ARTIFACT, generatedAt: AT },
    );
    expect(renderCompliancePacket(small)).toContain('➖ N/A');
    const empty = {
      ...small,
      frameworks: ['soc2' as const, 'iso27001' as const],
      verdicts: small.verdicts.filter((v) => v.framework === 'soc2'),
    };
    expect(renderCompliancePacket(empty)).not.toContain('## ISO/IEC 27001');
  });

  it('omits the unmapped section when everything is mapped', () => {
    const emptyMapper = new ComplianceControlMapper({ rules: [] });
    const clean = renderCompliancePacket(
      emptyMapper.build({ diagnostics: [] }, { artifact: ARTIFACT, generatedAt: AT }),
    );
    expect(clean).not.toContain('## Unmapped rules');
  });

  it('lists built-in security rules with no mapping', () => {
    const custom = new ComplianceControlMapper({
      rules: [{ id: 'security/new-check', category: 'security' }],
    });
    const packet = custom.build({ diagnostics: [] }, { artifact: ARTIFACT, generatedAt: AT });
    expect(renderCompliancePacket(packet)).toContain(
      '`security/new-check` (built-in security rule)',
    );
  });
});

describe('defaults', () => {
  it('works with no options: no catalog to trace against, so every rule id is custom', () => {
    const bare = new ComplianceControlMapper();
    const packet = bare.build(
      { diagnostics: [{ rule: 'general/version', severity: 'warning' }] },
      { artifact: ARTIFACT, generatedAt: AT },
    );
    expect(packet.verdicts).toHaveLength(CONTROL_MAPPINGS.length);
    expect(packet.unmapped).toEqual({ custom: [], builtinSecurity: [] });
    expect(
      bare.findUnmapped({ diagnostics: [{ rule: 'acme/x', severity: 'error' }] }).custom,
    ).toEqual(['acme/x']);
  });
});

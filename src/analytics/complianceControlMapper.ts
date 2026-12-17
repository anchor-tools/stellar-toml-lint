/**
 * Maps lint findings and security audit checks onto formal control IDs, for auditors.
 *
 * Anchors going through a SOC 2 Type II, ISO/IEC 27001 or NIST CSF 2.0 assessment have to show
 * which technical check supports which control. This module keeps a declarative registry that
 * links `stellar-toml-lint` rule ids and audit commands to control ids in three frameworks,
 * and turns a lint report (plus the results of any audit commands that were run) into a
 * per-control verdict with the evidence behind it.
 *
 * Control ids and titles follow the published frameworks: NIST CSF 2.0 subcategories (`PR.DS-02`),
 * SOC 2 Trust Services Criteria for the Security category (`CC6.1`), and ISO/IEC 27001:2022
 * Annex A (`A.8.24`). The mapping says which check is relevant evidence for a control; it is an
 * aid for the people preparing an audit and is not itself an attestation of compliance.
 *
 * Verdict rules for a control, over the items mapped to it:
 *
 * - `fail`: a mapped rule reported an error, or a mapped audit check failed.
 * - `partial`: nothing failed, but a mapped rule only warned, or a mapped audit check was not
 *   supplied while others were evaluated, so the control is not fully evidenced.
 * - `pass`: every mapped rule is clean and every mapped audit check passed.
 * - `not-applicable`: the control is evidenced only by audit checks and none was supplied, so
 *   nothing about it was evaluated.
 *
 * A lint rule that ran and found nothing is evidence of a pass; a rule's absence from the report
 * is not distinguished from "ran clean" because a report lists findings, not executed rules.
 */
import { createHash } from 'node:crypto';
import type { Rule, Severity } from '../types.js';

export type Framework = 'nist-csf' | 'soc2' | 'iso27001';
export const FRAMEWORKS: readonly Framework[] = ['nist-csf', 'soc2', 'iso27001'];

export type ControlStatus = 'pass' | 'fail' | 'partial' | 'not-applicable';

export const FRAMEWORK_LABEL: Record<Framework, string> = {
  'nist-csf': 'NIST CSF 2.0',
  soc2: 'SOC 2 Trust Services Criteria',
  iso27001: 'ISO/IEC 27001:2022 Annex A',
};

export interface ControlMapping {
  framework: Framework;
  /** The control id as the framework writes it, such as `CC6.1`. */
  control: string;
  title: string;
  /** Lint rule ids that are evidence for the control. */
  rules: readonly string[];
  /**
   * Audit command or flag names (`audit-ciphers`, `audit-hsts`) whose result is evidence for the
   * control. Their result is passed to the mapper as an {@link AuditCheckResult}.
   */
  checks: readonly string[];
}

const SECRET_RULES = [
  'security/secret-stellar-seed',
  'security/secret-aws-access-key',
  'security/secret-aws-secret-key',
  'security/secret-github-token',
  'security/secret-private-key',
  'security/secret-bearer-token',
  'security/secret-high-entropy',
] as const;

const WEBVIEW_RULES = [
  'sep24/webview-unverifiable',
  'sep24/webview-missing-csp',
  'sep24/webview-missing-frame-ancestors',
  'sep24/webview-wildcard-frame-ancestors',
  'sep24/webview-weak-frame-options',
  'sep24/webview-missing-referrer-policy',
  'sep24/webview-weak-referrer-policy',
  'sep24/webview-script-without-sri',
] as const;

const CRYPTO_RULES = [
  'crypto/malformed-signature',
  'crypto/invalid-secp256k1-signature',
  'crypto/bridge-signer-unmatched',
  'kzg/invalid-proof',
  'kzg/srs-unloaded',
  'kzg/malformed-commitment',
] as const;

const AUTH_RULES = [
  'general/auth-requires-signing-key',
  'general/kyc-requires-auth',
  'general/sep24-requires-auth',
  'general/sep38-requires-auth',
] as const;

const TRANSPORT_RULES = [
  'general/https-endpoints',
  'security/deprecated-tls-version',
  'security/weak-cipher-suite',
  'sep24/webview-missing-hsts',
  'sep24/webview-weak-hsts',
  'sep24/webview-mixed-content',
] as const;

/** The built-in registry. Every rule id here is checked against the real rule list in tests. */
export const CONTROL_MAPPINGS: readonly ControlMapping[] = [
  // ---- NIST CSF 2.0 ----
  {
    framework: 'nist-csf',
    control: 'PR.DS-02',
    title: 'The confidentiality, integrity, and availability of data-in-transit are protected',
    rules: [...TRANSPORT_RULES, ...CRYPTO_RULES],
    checks: ['audit-ciphers', 'audit-hsts'],
  },
  {
    framework: 'nist-csf',
    control: 'PR.AA-01',
    title: 'Identities and credentials for authorized users, services, and hardware are managed',
    rules: ['general/signing-keys', 'general/auth-requires-signing-key', ...SECRET_RULES],
    checks: ['audit-key-separation'],
  },
  {
    framework: 'nist-csf',
    control: 'PR.AA-03',
    title: 'Users, services, and hardware are authenticated',
    rules: AUTH_RULES,
    checks: ['audit-sep10-isolation'],
  },
  {
    framework: 'nist-csf',
    control: 'PR.PS-01',
    title: 'Configuration management practices are established and applied',
    rules: [
      'general/version',
      'general/deprecated-field',
      'general/unknown-field',
      'general/empty-string-value',
      'file/max-size',
    ],
    checks: [],
  },
  {
    framework: 'nist-csf',
    control: 'PR.IR-01',
    title: 'Networks and environments are protected from unauthorized logical access and usage',
    rules: [...WEBVIEW_RULES, 'gitops/ingress-cors'],
    checks: [],
  },
  {
    framework: 'nist-csf',
    control: 'DE.CM-01',
    title: 'Networks and network services are monitored to find potentially adverse events',
    rules: ['network/horizon-unreachable', 'network/org-url-unreachable'],
    checks: ['probe-sla'],
  },
  {
    framework: 'nist-csf',
    control: 'ID.RA-01',
    title: 'Vulnerabilities in assets are identified, validated, and recorded',
    rules: ['network/horizon-protocol-outdated', 'soroban/contract-expired'],
    checks: [],
  },
  // ---- SOC 2 ----
  {
    framework: 'soc2',
    control: 'CC6.1',
    title: 'Logical access security software, infrastructure, and architectures',
    rules: ['general/signing-keys', ...AUTH_RULES, ...SECRET_RULES],
    checks: ['audit-key-separation'],
  },
  {
    framework: 'soc2',
    control: 'CC6.6',
    title: 'Logical access security measures against threats from outside system boundaries',
    rules: ['general/https-endpoints', ...WEBVIEW_RULES],
    checks: [],
  },
  {
    framework: 'soc2',
    control: 'CC6.7',
    title: 'Restriction of the transmission, movement, and removal of information',
    rules: TRANSPORT_RULES,
    checks: ['audit-ciphers', 'audit-hsts'],
  },
  {
    framework: 'soc2',
    control: 'CC7.1',
    title: 'Detection and monitoring of configuration changes and newly introduced vulnerabilities',
    rules: ['network/horizon-protocol-outdated', 'general/deprecated-field', 'general/version'],
    checks: ['detect-drift'],
  },
  {
    framework: 'soc2',
    control: 'CC7.2',
    title: 'Monitoring of system components for anomalies indicative of malicious acts or failures',
    rules: ['network/org-url-unreachable', 'validators/stellar-history-json-unreachable'],
    checks: ['probe-sla'],
  },
  {
    framework: 'soc2',
    control: 'CC8.1',
    title: 'Authorization, design, testing, and approval of changes to infrastructure',
    rules: [
      'gitops/ingress-stellar-toml-route',
      'gitops/iac-deployment',
      'gitops/certificate-expired',
    ],
    checks: ['detect-drift'],
  },
  // ---- ISO/IEC 27001:2022 Annex A ----
  {
    framework: 'iso27001',
    control: 'A.8.24',
    title: 'Use of cryptography',
    rules: ['security/deprecated-tls-version', 'security/weak-cipher-suite', ...CRYPTO_RULES],
    checks: ['audit-ciphers'],
  },
  {
    framework: 'iso27001',
    control: 'A.8.5',
    title: 'Secure authentication',
    rules: ['general/signing-keys', ...AUTH_RULES],
    checks: ['audit-sep10-isolation'],
  },
  {
    framework: 'iso27001',
    control: 'A.8.12',
    title: 'Data leakage prevention',
    rules: SECRET_RULES,
    checks: [],
  },
  {
    framework: 'iso27001',
    control: 'A.8.9',
    title: 'Configuration management',
    rules: [
      'general/version',
      'general/unknown-field',
      'general/deprecated-field',
      'general/empty-string-value',
      'file/max-size',
    ],
    checks: [],
  },
  {
    framework: 'iso27001',
    control: 'A.8.20',
    title: 'Networks security',
    rules: ['general/https-endpoints', 'network/passphrase', 'gitops/ingress-tls-secret'],
    checks: ['audit-hsts'],
  },
  {
    framework: 'iso27001',
    control: 'A.8.8',
    title: 'Management of technical vulnerabilities',
    rules: ['network/horizon-protocol-outdated', 'soroban/contract-expired'],
    checks: [],
  },
];

/** The result of one audit command (`audit-ciphers`, `audit-hsts`, ...) a run included. */
export interface AuditCheckResult {
  id: string;
  status: 'pass' | 'fail' | 'warning';
  /** A short human-readable note, or the report location, shown as evidence. */
  detail?: string;
  /** When the check ran, if known. */
  timestamp?: string;
}

export interface EvidenceDiagnostic {
  rule: string;
  severity: Severity;
  message?: string;
  position?: { line: number; column: number };
}

/** What the mapper consumes: a lint report and, optionally, audit command results. */
export interface ComplianceInput {
  /** Name of the linted file, used in evidence locations. */
  file?: string;
  diagnostics: readonly EvidenceDiagnostic[];
  checks?: readonly AuditCheckResult[];
}

export interface EvidenceItem {
  kind: 'rule' | 'check';
  id: string;
  status: 'pass' | 'fail' | 'warning' | 'not-run';
  /** Findings for a rule; 0 for a check. */
  count: number;
  /** `file:line:column` of each finding (rules only), in report order. */
  locations: string[];
  detail?: string;
  timestamp?: string;
}

export interface ControlVerdict {
  framework: Framework;
  control: string;
  title: string;
  status: ControlStatus;
  evidence: EvidenceItem[];
}

export interface Artifact {
  name: string;
  sha256: string;
}

export interface UnmappedRules {
  /** Rule ids from outside the built-in catalog that no mapping covers. */
  custom: string[];
  /** Built-in security-category rules that no mapping covers. */
  builtinSecurity: string[];
}

export interface CompliancePacket {
  generatedAt: string;
  artifact: Artifact;
  frameworks: Framework[];
  verdicts: ControlVerdict[];
  summary: Record<ControlStatus, number>;
  unmapped: UnmappedRules;
}

export function sha256Hex(content: string | Uint8Array): string {
  return createHash('sha256').update(content).digest('hex');
}

export interface MapperOptions {
  /** Mappings added to the built-in registry, for custom rules and local controls. */
  extraMappings?: readonly ControlMapping[];
  /** The rules the build knows about, for the traceability check. */
  rules?: readonly Pick<Rule, 'id' | 'category'>[];
}

/** Parses `--framework`: one framework, a comma list, or `all`. */
export function parseFrameworks(value: string): Framework[] {
  if (value === 'all') return [...FRAMEWORKS];
  const picked: Framework[] = [];
  for (const part of value.split(',').map((p) => p.trim())) {
    if (!(FRAMEWORKS as readonly string[]).includes(part)) {
      throw new Error(
        `Unknown framework "${part}". Expected soc2, iso27001, nist-csf, or all (or a comma list).`,
      );
    }
    if (!picked.includes(part as Framework)) picked.push(part as Framework);
  }
  return picked;
}

export class ComplianceControlMapper {
  private readonly mappings: readonly ControlMapping[];
  private readonly rules: readonly Pick<Rule, 'id' | 'category'>[];

  constructor(options: MapperOptions = {}) {
    this.mappings = [...CONTROL_MAPPINGS, ...(options.extraMappings ?? [])];
    this.rules = options.rules ?? [];
  }

  /** The mappings of the chosen frameworks, in registry order. */
  mappingsFor(frameworks: readonly Framework[]): ControlMapping[] {
    return this.mappings.filter((m) => frameworks.includes(m.framework));
  }

  /** The verdict of one control against one report. */
  evaluate(mapping: ControlMapping, input: ComplianceInput): ControlVerdict {
    const file = input.file ?? 'stellar.toml';
    const evidence: EvidenceItem[] = [];
    for (const id of mapping.rules) {
      const findings = input.diagnostics.filter((d) => d.rule === id);
      const errors = findings.some((d) => d.severity === 'error');
      evidence.push({
        kind: 'rule',
        id,
        status: errors ? 'fail' : findings.length > 0 ? 'warning' : 'pass',
        count: findings.length,
        locations: findings.map((d) =>
          d.position !== undefined ? `${file}:${d.position.line}:${d.position.column}` : file,
        ),
      });
    }
    for (const id of mapping.checks) {
      const result = input.checks?.find((c) => c.id === id);
      evidence.push({
        kind: 'check',
        id,
        status: result === undefined ? 'not-run' : result.status,
        count: 0,
        locations: [],
        ...(result?.detail !== undefined ? { detail: result.detail } : {}),
        ...(result?.timestamp !== undefined ? { timestamp: result.timestamp } : {}),
      });
    }
    return {
      framework: mapping.framework,
      control: mapping.control,
      title: mapping.title,
      status: rollUp(evidence),
      evidence,
    };
  }

  /**
   * Rule ids that cannot be traced to a control: custom (non-built-in) ids found in the report
   * or passed in `declared`, and built-in security rules, that no mapping lists.
   */
  findUnmapped(input: ComplianceInput, declared: readonly string[] = []): UnmappedRules {
    const mapped = new Set(this.mappings.flatMap((m) => [...m.rules]));
    const builtin = new Set(this.rules.map((r) => r.id));
    const seen = new Set([...input.diagnostics.map((d) => d.rule), ...declared]);
    const custom = [...seen].filter((id) => !builtin.has(id) && !mapped.has(id)).sort();
    const builtinSecurity = this.rules
      .filter((r) => r.category === 'security' && !mapped.has(r.id))
      .map((r) => r.id)
      .sort();
    return { custom, builtinSecurity };
  }

  /** Builds the full packet: a verdict for every control of the chosen frameworks. */
  build(
    input: ComplianceInput,
    options: {
      frameworks?: readonly Framework[];
      artifact: Artifact;
      generatedAt: string;
      declaredRules?: readonly string[];
    },
  ): CompliancePacket {
    const frameworks = [...(options.frameworks ?? FRAMEWORKS)];
    const verdicts = this.mappingsFor(frameworks).map((m) => this.evaluate(m, input));
    const summary: Record<ControlStatus, number> = {
      pass: 0,
      fail: 0,
      partial: 0,
      'not-applicable': 0,
    };
    for (const v of verdicts) summary[v.status]++;
    return {
      generatedAt: options.generatedAt,
      artifact: options.artifact,
      frameworks,
      verdicts,
      summary,
      unmapped: this.findUnmapped(input, options.declaredRules),
    };
  }
}

/** Combines the evidence of one control into its verdict. */
export function rollUp(evidence: readonly EvidenceItem[]): ControlStatus {
  const evaluated = evidence.filter((e) => e.status !== 'not-run');
  if (evaluated.length === 0) return 'not-applicable';
  if (evaluated.some((e) => e.status === 'fail')) return 'fail';
  if (evaluated.some((e) => e.status === 'warning') || evaluated.length < evidence.length) {
    return 'partial';
  }
  return 'pass';
}

const BADGE: Record<ControlStatus, string> = {
  pass: '✅ PASS',
  fail: '❌ FAIL',
  partial: '⚠️ PARTIAL',
  'not-applicable': '➖ N/A',
};

const ITEM_BADGE: Record<EvidenceItem['status'], string> = {
  pass: 'pass',
  fail: 'fail',
  warning: 'warning',
  'not-run': 'not run',
};

function escapeCell(value: string): string {
  return value
    .replace(/\\/g, '\\\\')
    .replace(/\|/g, '\\|')
    .replace(/[\r\n]+/g, ' ');
}

/** Auditor-ready Markdown: artifact hash, a summary, then each control with its evidence. */
export function renderCompliancePacket(packet: CompliancePacket): string {
  const lines: string[] = [];
  lines.push('# Compliance evidence packet', '');
  lines.push(`- Generated: ${packet.generatedAt}`);
  lines.push(`- Artifact: \`${packet.artifact.name}\``);
  lines.push(`- Artifact SHA-256: \`${packet.artifact.sha256}\``);
  lines.push(`- Frameworks: ${packet.frameworks.map((f) => FRAMEWORK_LABEL[f]).join(', ')}`);
  lines.push('');
  lines.push('| Pass | Fail | Partial | N/A |', '| ---: | ---: | ---: | ---: |');
  lines.push(
    `| ${packet.summary.pass} | ${packet.summary.fail} | ${packet.summary.partial} | ${packet.summary['not-applicable']} |`,
    '',
  );
  for (const framework of packet.frameworks) {
    const verdicts = packet.verdicts.filter((v) => v.framework === framework);
    if (verdicts.length === 0) continue;
    lines.push(`## ${FRAMEWORK_LABEL[framework]}`, '');
    lines.push('| Control | Status | Title |', '| --- | --- | --- |');
    for (const v of verdicts) {
      lines.push(`| ${v.control} | ${BADGE[v.status]} | ${escapeCell(v.title)} |`);
    }
    lines.push('');
    for (const v of verdicts) {
      lines.push(`### ${v.control} ${BADGE[v.status]}`, '');
      lines.push(
        '| Evidence | Id | Result | Findings | Locations |',
        '| --- | --- | --- | ---: | --- |',
      );
      for (const e of v.evidence) {
        const where = [...e.locations, ...(e.detail !== undefined ? [e.detail] : [])];
        lines.push(
          `| ${e.kind} | \`${e.id}\` | ${ITEM_BADGE[e.status]} | ${e.count} | ${escapeCell(where.join('; '))} |`,
        );
      }
      lines.push('');
    }
  }
  if (packet.unmapped.custom.length > 0 || packet.unmapped.builtinSecurity.length > 0) {
    lines.push('## Unmapped rules', '');
    lines.push(
      'These rules are not linked to any control, so their findings are not traceable:',
      '',
    );
    for (const id of packet.unmapped.custom) lines.push(`- \`${id}\` (custom rule)`);
    for (const id of packet.unmapped.builtinSecurity)
      lines.push(`- \`${id}\` (built-in security rule)`);
    lines.push('');
  }
  return `${lines.join('\n').trimEnd()}\n`;
}

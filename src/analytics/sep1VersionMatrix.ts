/**
 * SEP-1 revision tracker and compatibility matrix.
 *
 * `stellar.toml` carries a `VERSION` that tells parsers which fields to expect.
 * Anchors drift: a file declares `2.0.0` while using `ANCHOR_QUOTE_SERVER`, or
 * keeps `AUTH_SERVER` long after the spec deprecated it. This module encodes
 * which SEP-1 revision introduced, modified or deprecated each field, so a file
 * can be checked against its own declared version and two revisions can be
 * compared.
 *
 * The timeline is derived from the revision history of
 * stellar/stellar-protocol `ecosystem/sep-0001.md` (the commit that added each
 * field, in date order). SEP-1 does not publish a per-field changelog, so the
 * mapping of commits onto minor versions is this tool's own grouping; every
 * entry names the SEP-1 change it comes from in `source`.
 */

import type { Diagnostic, Severity } from '../types.js';

export const SEP1_VERSIONS = [
  '2.0.0',
  '2.1.0',
  '2.2.0',
  '2.3.0',
  '2.4.0',
  '2.5.0',
  '2.6.0',
  '2.7.0',
] as const;

export type Sep1Version = (typeof SEP1_VERSIONS)[number];

export type ChangeKind = 'added' | 'modified' | 'deprecated';

/** One field-level change in one SEP-1 revision. */
export interface FieldChange {
  /** `NAME` for a top-level key, `TABLE.name` / `TABLE[].name` for table keys. */
  field: string;
  version: Sep1Version;
  kind: ChangeKind;
  note: string;
}

const SPEC_URL = 'https://github.com/stellar/stellar-protocol/blob/master/ecosystem/sep-0001.md';

/**
 * Fields that exist in every revision (the 2.0.0 baseline). They are listed so
 * the matrix can say a field is known and always available, not to be compared.
 */
const BASELINE_FIELDS = [
  'VERSION',
  'NETWORK_PASSPHRASE',
  'FEDERATION_SERVER',
  'AUTH_SERVER',
  'TRANSFER_SERVER',
  'KYC_SERVER',
  'WEB_AUTH_ENDPOINT',
  'SIGNING_KEY',
  'ACCOUNTS',
  'URI_REQUEST_SIGNING_KEY',
];

export const SEP1_FIELD_TIMELINE: readonly FieldChange[] = [
  {
    field: 'TRANSFER_SERVER_SEP0024',
    version: '2.1.0',
    kind: 'added',
    note: 'SEP-24 transfer server (SEP-1 change "Add SEP-24 Transfer Server Field", Feb 2020)',
  },
  {
    field: 'HORIZON_URL',
    version: '2.1.0',
    kind: 'added',
    note: 'Public-facing Horizon instance',
  },
  {
    field: 'DIRECT_PAYMENT_SERVER',
    version: '2.2.0',
    kind: 'added',
    note: 'SEP-31 direct payment server (Sep 2020)',
  },
  {
    field: 'AUTH_SERVER',
    version: '2.3.0',
    kind: 'deprecated',
    note: 'SEP-3 compliance protocol is deprecated (Nov 2020)',
  },
  {
    field: 'SIGNING_KEY',
    version: '2.3.0',
    kind: 'modified',
    note: 'Documented as the SEP-10 signing key; SEP-3 usage marked deprecated',
  },
  {
    field: 'ORG_LICENSING_AUTHORITY',
    version: '2.3.0',
    kind: 'modified',
    note: 'Wording widened to licenses, registrations and authorizations (Dec 2020)',
  },
  {
    field: 'ORG_LICENSE_TYPE',
    version: '2.3.0',
    kind: 'modified',
    note: 'Wording widened to licenses, registrations and authorizations (Dec 2020)',
  },
  {
    field: 'ORG_LICENSE_NUMBER',
    version: '2.3.0',
    kind: 'modified',
    note: 'Wording widened to licenses, registrations and authorizations (Dec 2020)',
  },
  {
    field: 'CURRENCIES[].attestation_of_reserve',
    version: '2.3.0',
    kind: 'added',
    note: 'URL of a proof of reserves (Jan 2021)',
  },
  {
    field: 'DOCUMENTATION.ORG_SUPPORT_EMAIL',
    version: '2.4.0',
    kind: 'added',
    note: 'Support contact for users (Apr 2021)',
  },
  {
    field: 'DOCUMENTATION.ORG_OFFICIAL_EMAIL',
    version: '2.4.0',
    kind: 'modified',
    note: 'Redefined as the business-partner contact (Apr 2021)',
  },
  {
    field: 'ANCHOR_QUOTE_SERVER',
    version: '2.4.0',
    kind: 'added',
    note: 'SEP-38 quote server (Apr 2021)',
  },
  {
    field: 'CURRENCIES[].anchor_asset_type',
    version: '2.5.0',
    kind: 'modified',
    note: 'New accepted value "nft" (May 2022)',
  },
  {
    field: 'CURRENCIES[].contract',
    version: '2.6.0',
    kind: 'added',
    note: 'Contract ID of a SEP-41 token contract (Feb 2024)',
  },
  {
    field: 'WEB_AUTH_FOR_CONTRACTS_ENDPOINT',
    version: '2.7.0',
    kind: 'added',
    note: 'SEP-45 web authentication for contract accounts (Feb 2025)',
  },
  {
    field: 'WEB_AUTH_CONTRACT_ID',
    version: '2.7.0',
    kind: 'added',
    note: 'SEP-45 web authentication contract ID (Feb 2025)',
  },
];

export const LATEST_SEP1_VERSION: Sep1Version = SEP1_VERSIONS[
  SEP1_VERSIONS.length - 1
] as Sep1Version;
const OLDEST_SEP1_VERSION: Sep1Version = SEP1_VERSIONS[0] as Sep1Version;

export const RULE_FORWARD_LEAK = 'general/version-forward-leak';
export const RULE_DEPRECATED = 'general/version-deprecated-field';
export const RULE_MISSING = 'general/version-missing';
export const RULE_INVALID = 'general/version-invalid';
export const RULE_UNKNOWN = 'general/version-unknown';

export interface Semver {
  major: number;
  minor: number;
  patch: number;
}

/** Strict `MAJOR.MINOR.PATCH`: no prefix, no pre-release, no leading zeros. */
export function parseSemver(value: string): Semver | undefined {
  const parts = value.split('.');
  if (parts.length !== 3) return undefined;
  const numbers: number[] = [];
  for (const part of parts) {
    if (!/^(0|[1-9]\d{0,8})$/.test(part)) return undefined;
    numbers.push(Number(part));
  }
  const [major = 0, minor = 0, patch = 0] = numbers;
  return { major, minor, patch };
}

/** Negative when `a < b`, zero when equal, positive when `a > b`. */
export function compareSemver(a: string, b: string): number {
  const left = parseSemver(a);
  const right = parseSemver(b);
  if (left === undefined || right === undefined) {
    throw new Sep1VersionError(`Not a semantic version: ${left === undefined ? a : b}`);
  }
  return left.major - right.major || left.minor - right.minor || left.patch - right.patch;
}

export class Sep1VersionError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'Sep1VersionError';
  }
}

export interface VersionRange {
  from: string;
  to: string;
}

/** Parses `2.0.0..2.6.0`. */
export function parseCompareRange(value: string): VersionRange {
  const parts = value.split('..');
  const [from, to] = parts;
  if (parts.length !== 2 || from === undefined || to === undefined || !from || !to) {
    throw new Sep1VersionError(
      `--compare expects <from>..<to>, e.g. 2.0.0..2.6.0 (got "${value}")`,
    );
  }
  return { from, to };
}

export interface VersionMatrix {
  from: Sep1Version;
  to: Sep1Version;
  /** True when the range was given newest-first and has been put in order. */
  reversed: boolean;
  added: FieldChange[];
  modified: FieldChange[];
  deprecated: FieldChange[];
  /** The revisions the range steps through, from and to included. */
  steps: Sep1Version[];
}

export interface FieldUsage {
  field: string;
  introducedIn: Sep1Version;
  /** Concrete dotted path of the first occurrence, e.g. `CURRENCIES[1].contract`. */
  path: string;
}

export interface VersionCheck {
  /** The raw `VERSION` value, when it is a string. */
  declaredVersion: string | undefined;
  /** The newest known revision that is not newer than the declared version. */
  effectiveVersion: Sep1Version | undefined;
  /** The lowest revision that contains every tracked field the file uses. */
  minimumVersion: Sep1Version;
  /** Value to set `VERSION` to, or `undefined` when the declaration already fits. */
  suggestedVersion: Sep1Version | undefined;
  usedFields: FieldUsage[];
  diagnostics: Diagnostic[];
}

export interface CheckOptions {
  /** Maps a dotted source path to a position, so diagnostics can point at the field. */
  locate?: (path: string) => { line: number; column: number } | undefined;
  /** Per-rule severity override; `off` drops the rule. */
  severities?: Record<string, Severity | 'off'>;
}

type Doc = Record<string, unknown>;

function isDoc(value: unknown): value is Doc {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

export class Sep1VersionMatrixChecker {
  private readonly byField = new Map<string, FieldChange[]>();

  constructor(private readonly timeline: readonly FieldChange[] = SEP1_FIELD_TIMELINE) {
    for (const change of timeline) {
      const list = this.byField.get(change.field) ?? [];
      list.push(change);
      this.byField.set(change.field, list);
    }
  }

  versions(): readonly Sep1Version[] {
    return SEP1_VERSIONS;
  }

  /** Revision that first added `field`; the 2.0.0 baseline when it was always there. */
  introducedIn(field: string): Sep1Version | undefined {
    const added = this.byField.get(field)?.find((change) => change.kind === 'added');
    if (added) return added.version;
    return BASELINE_FIELDS.includes(field) || this.byField.has(field)
      ? OLDEST_SEP1_VERSION
      : undefined;
  }

  deprecatedIn(field: string): Sep1Version | undefined {
    return this.byField.get(field)?.find((change) => change.kind === 'deprecated')?.version;
  }

  /** The newest known revision not newer than `version`, or `undefined` below 2.0.0. */
  resolveRevision(version: string): Sep1Version | undefined {
    let resolved: Sep1Version | undefined;
    for (const known of SEP1_VERSIONS) {
      if (compareSemver(known, version) <= 0) resolved = known;
    }
    return resolved;
  }

  /** Every change in the half-open range `(from, to]`, grouped by kind. */
  compare(from: string, to: string): VersionMatrix {
    const left = this.requireKnown(from);
    const right = this.requireKnown(to);
    const reversed = compareSemver(left, right) > 0;
    const low = reversed ? right : left;
    const high = reversed ? left : right;
    const inRange = this.timeline.filter(
      (change) =>
        compareSemver(change.version, low) > 0 && compareSemver(change.version, high) <= 0,
    );
    return {
      from: low,
      to: high,
      reversed,
      added: inRange.filter((change) => change.kind === 'added'),
      modified: inRange.filter((change) => change.kind === 'modified'),
      deprecated: inRange.filter((change) => change.kind === 'deprecated'),
      steps: SEP1_VERSIONS.filter(
        (known) => compareSemver(known, low) >= 0 && compareSemver(known, high) <= 0,
      ),
    };
  }

  /** One matrix per adjacent pair, 2.0.0 to the latest revision. */
  transitions(): VersionMatrix[] {
    const result: VersionMatrix[] = [];
    for (let i = 1; i < SEP1_VERSIONS.length; i++) {
      result.push(this.compare(SEP1_VERSIONS[i - 1] as string, SEP1_VERSIONS[i] as string));
    }
    return result;
  }

  /** Tracked fields a parsed document uses, in document order, without duplicates. */
  collectUsedFields(doc: Doc): FieldUsage[] {
    const used = new Map<string, FieldUsage>();
    const note = (field: string, path: string): void => {
      const introducedIn = this.introducedIn(field);
      if (introducedIn !== undefined && !used.has(field)) {
        used.set(field, { field, introducedIn, path });
      }
    };
    for (const [key, value] of Object.entries(doc)) {
      note(key, key);
      if (key === 'DOCUMENTATION' && isDoc(value)) {
        for (const inner of Object.keys(value))
          note(`DOCUMENTATION.${inner}`, `DOCUMENTATION.${inner}`);
      }
      if (Array.isArray(value)) {
        value.forEach((row, index) => {
          if (!isDoc(row)) return;
          for (const inner of Object.keys(row))
            note(`${key}[].${inner}`, `${key}[${index}].${inner}`);
        });
      }
    }
    return [...used.values()];
  }

  /** Checks a parsed `stellar.toml` against the `VERSION` it declares. */
  check(doc: Doc, options: CheckOptions = {}): VersionCheck {
    const diagnostics: Diagnostic[] = [];
    const usedFields = this.collectUsedFields(doc);
    const severity = (rule: string, fallback: Severity): Severity | undefined => {
      const override = options.severities?.[rule];
      return override === 'off' ? undefined : (override ?? fallback);
    };
    const report = (
      rule: string,
      fallback: Severity,
      message: string,
      path: string,
      suggestion: string,
    ): void => {
      const level = severity(rule, fallback);
      if (level === undefined) return;
      const position = options.locate?.(path);
      diagnostics.push({
        rule,
        severity: level,
        category: 'general',
        message,
        path,
        ...(position ? { position } : {}),
        helpUri: SPEC_URL,
        suggestion,
      });
    };

    let minimumVersion: Sep1Version = OLDEST_SEP1_VERSION;
    for (const usage of usedFields) {
      if (compareSemver(usage.introducedIn, minimumVersion) > 0)
        minimumVersion = usage.introducedIn;
    }

    const raw = doc.VERSION;
    const declaredVersion = typeof raw === 'string' ? raw : undefined;
    let effectiveVersion: Sep1Version | undefined;
    let suggestedVersion: Sep1Version | undefined;

    if (raw === undefined) {
      suggestedVersion = minimumVersion;
      report(
        RULE_MISSING,
        'info',
        `VERSION is missing; the fields in use need SEP-1 ${minimumVersion} or later`,
        'VERSION',
        `Add VERSION="${minimumVersion}".`,
      );
    } else if (declaredVersion === undefined || parseSemver(declaredVersion) === undefined) {
      suggestedVersion = minimumVersion;
      report(
        RULE_INVALID,
        'warning',
        `VERSION ${JSON.stringify(raw)} is not a MAJOR.MINOR.PATCH string`,
        'VERSION',
        `Use VERSION="${minimumVersion}", the lowest revision that covers every field in use.`,
      );
    } else {
      effectiveVersion = this.resolveRevision(declaredVersion);
      if (effectiveVersion === undefined) {
        suggestedVersion = minimumVersion;
        report(
          RULE_UNKNOWN,
          'warning',
          `VERSION "${declaredVersion}" predates SEP-1 ${OLDEST_SEP1_VERSION}`,
          'VERSION',
          `Use VERSION="${minimumVersion}".`,
        );
      } else {
        if (compareSemver(declaredVersion, LATEST_SEP1_VERSION) > 0) {
          report(
            RULE_UNKNOWN,
            'info',
            `VERSION "${declaredVersion}" is newer than the latest SEP-1 revision this tool knows (${LATEST_SEP1_VERSION})`,
            'VERSION',
            `Fields are checked as if the file declared ${LATEST_SEP1_VERSION}.`,
          );
        }
        for (const usage of usedFields) {
          if (compareSemver(usage.introducedIn, effectiveVersion) > 0) {
            report(
              RULE_FORWARD_LEAK,
              'warning',
              `${usage.field} was introduced in SEP-1 ${usage.introducedIn} but VERSION is "${declaredVersion}"`,
              usage.path,
              `Set VERSION="${minimumVersion}", the lowest revision that covers every field in use, or remove ${usage.field}.`,
            );
          }
          const deprecatedIn = this.deprecatedIn(usage.field);
          if (deprecatedIn !== undefined && compareSemver(deprecatedIn, effectiveVersion) <= 0) {
            report(
              RULE_DEPRECATED,
              'info',
              `${usage.field} is deprecated as of SEP-1 ${deprecatedIn}`,
              usage.path,
              `Stop relying on ${usage.field}; see the SEP-1 field table for the replacement.`,
            );
          }
        }
        if (compareSemver(minimumVersion, effectiveVersion) > 0) suggestedVersion = minimumVersion;
      }
    }

    return {
      declaredVersion,
      effectiveVersion,
      minimumVersion,
      suggestedVersion,
      usedFields,
      diagnostics,
    };
  }

  private requireKnown(version: string): Sep1Version {
    if (parseSemver(version) === undefined) {
      throw new Sep1VersionError(`"${version}" is not a MAJOR.MINOR.PATCH version`);
    }
    const known = SEP1_VERSIONS.find((candidate) => candidate === version);
    if (known === undefined) {
      throw new Sep1VersionError(
        `Unknown SEP-1 revision "${version}"; known revisions: ${SEP1_VERSIONS.join(', ')}`,
      );
    }
    return known;
  }
}

function describeChange(change: FieldChange): string {
  return `${change.field} (${change.version}): ${change.note}`;
}

export function renderMatrixText(matrices: readonly VersionMatrix[]): string {
  const lines: string[] = [];
  for (const matrix of matrices) {
    lines.push(
      `SEP-1 ${matrix.from} -> ${matrix.to}${matrix.reversed ? ' (range was reversed)' : ''}`,
    );
    const groups: [string, FieldChange[]][] = [
      ['Added', matrix.added],
      ['Modified', matrix.modified],
      ['Deprecated', matrix.deprecated],
    ];
    for (const [label, changes] of groups) {
      lines.push(`  ${label}: ${changes.length === 0 ? 'none' : ''}`.trimEnd());
      for (const change of changes) lines.push(`    - ${describeChange(change)}`);
    }
  }
  return `${lines.join('\n')}\n`;
}

export function renderMatrixMarkdown(matrices: readonly VersionMatrix[]): string {
  const lines = ['| Revision | Added | Modified | Deprecated |', '| --- | --- | --- | --- |'];
  const cell = (changes: FieldChange[]): string =>
    changes.length === 0 ? '-' : changes.map((change) => `\`${change.field}\``).join('<br>');
  for (const matrix of matrices) {
    lines.push(
      `| ${matrix.from} -> ${matrix.to} | ${cell(matrix.added)} | ${cell(matrix.modified)} | ${cell(matrix.deprecated)} |`,
    );
  }
  return `${lines.join('\n')}\n`;
}

/**
 * Soroban RPC getFeeStats / getVersionInfo compatibility matrix tester.
 *
 * Fee strings are compared as BigInt stroop values so large fees never lose
 * precision, and protocol requirements are derived from Soroban features
 * declared in a stellar.toml file.
 */
import { parse } from 'smol-toml';

export const FEE_PERCENTILES = [
  'p10',
  'p20',
  'p30',
  'p40',
  'p50',
  'p60',
  'p70',
  'p80',
  'p90',
  'p95',
  'p99',
] as const;

export type FeePercentile = (typeof FEE_PERCENTILES)[number];

const FEE_FIELDS = ['min', 'mode', ...FEE_PERCENTILES, 'max'] as const;
const FEE_MONOTONIC_ORDER = ['min', ...FEE_PERCENTILES, 'max'] as const;

export interface FeeDistributionSummary {
  min: string;
  mode: string;
  p50: string;
  p95: string;
  p99: string;
  max: string;
  ledgerCount?: number;
}

export interface FeeStatsSummary {
  sorobanInclusionFee: FeeDistributionSummary;
  inclusionFee: FeeDistributionSummary;
}

export type VersionFieldStyle = 'snake_case' | 'camelCase' | 'mixed' | 'unknown';

export interface VersionInfoSummary {
  version: string;
  commitHash: string;
  captiveCoreVersion: string;
  protocolVersion: number;
  fieldStyle: VersionFieldStyle;
}

export type RpcMatrixIssueKind =
  | 'network-error'
  | 'rpc-error'
  | 'invalid-response'
  | 'missing-field'
  | 'invalid-fee-format'
  | 'non-monotonic'
  | 'invalid-ledger-count'
  | 'invalid-semver'
  | 'invalid-commit-hash'
  | 'invalid-protocol-version'
  | 'protocol-too-old'
  | 'variant-mismatch';

export interface RpcMatrixIssue {
  kind: RpcMatrixIssueKind;
  provider: string;
  field?: string;
  message: string;
  expected?: string | number;
  actual?: string | number;
}

export interface RpcProviderReport {
  name: string;
  url?: string;
  ok: boolean;
  feeStats?: FeeStatsSummary;
  versionInfo?: VersionInfoSummary;
  deprecationNotes: string[];
  issues: RpcMatrixIssue[];
}

export interface RpcFeeVersionMatrixReport {
  ok: boolean;
  requiredProtocolVersion: number;
  requiredFeatures: string[];
  providers: RpcProviderReport[];
}

export interface RpcProviderSource {
  name?: string;
  url?: string;
  /** Offline fixture for getFeeStats (the JSON-RPC result payload). */
  feeStats?: unknown;
  /** Offline fixture for getVersionInfo (the JSON-RPC result payload). */
  versionInfo?: unknown;
}

export interface RpcFeeVersionTesterOptions {
  fetchImpl?: typeof fetch;
  headers?: Record<string, string>;
  timeoutMs?: number;
}

export interface RpcMatrixRunOptions {
  /** stellar.toml source used to derive minimum protocol requirements. */
  stellarToml?: string;
  /** Explicit minimum protocol version, taking the max with TOML requirements. */
  minProtocolVersion?: number;
}

interface TomlRequirements {
  requiredProtocolVersion: number;
  features: string[];
}

type JsonRecord = Record<string, unknown>;

export function analyzeTomlRequirements(source: string): TomlRequirements {
  let parsed: Record<string, unknown>;
  try {
    parsed = parse(source);
  } catch {
    return { requiredProtocolVersion: 0, features: [] };
  }

  const features: string[] = [];
  let requiredProtocolVersion = 0;

  const currencies = Array.isArray(parsed.CURRENCIES) ? parsed.CURRENCIES : [];
  currencies.forEach((currency, index) => {
    if (isRecord(currency) && isNonEmptyString(currency.contract)) {
      features.push(`CURRENCIES[${index}].contract`);
      requiredProtocolVersion = Math.max(requiredProtocolVersion, 20);
    }
  });

  if (isNonEmptyString(parsed.WEB_AUTH_CONTRACT_ID)) {
    features.push('WEB_AUTH_CONTRACT_ID');
    requiredProtocolVersion = Math.max(requiredProtocolVersion, 22);
  }

  return { requiredProtocolVersion, features };
}

export class RpcFeeVersionMatrixTester {
  private readonly fetchImpl: typeof fetch;
  private readonly headers: Record<string, string>;
  private readonly timeoutMs: number;

  constructor(options: RpcFeeVersionTesterOptions = {}) {
    this.fetchImpl = options.fetchImpl ?? fetch;
    this.headers = options.headers ?? {};
    this.timeoutMs = options.timeoutMs ?? 30_000;
  }

  async run(
    providers: Array<string | RpcProviderSource>,
    options: RpcMatrixRunOptions = {},
  ): Promise<RpcFeeVersionMatrixReport> {
    const requirements = options.stellarToml
      ? analyzeTomlRequirements(options.stellarToml)
      : { requiredProtocolVersion: 0, features: [] };
    const explicitMin = options.minProtocolVersion ?? 0;
    const requiredProtocolVersion = Math.max(requirements.requiredProtocolVersion, explicitMin);

    const reports: RpcProviderReport[] = [];
    for (const provider of providers) {
      reports.push(await this.testProvider(provider, requiredProtocolVersion));
    }

    return {
      ok: reports.length > 0 && reports.every((report) => report.ok),
      requiredProtocolVersion,
      requiredFeatures: requirements.features,
      providers: reports,
    };
  }

  async testProvider(
    provider: string | RpcProviderSource,
    requiredProtocolVersion = 0,
  ): Promise<RpcProviderReport> {
    const source: RpcProviderSource = typeof provider === 'string' ? { url: provider } : provider;
    const name = source.name ?? providerNameFromUrl(source.url);
    const report: RpcProviderReport = {
      name,
      ...(source.url ? { url: source.url } : {}),
      ok: false,
      deprecationNotes: [],
      issues: [],
    };

    const feeStatsRaw =
      source.feeStats !== undefined
        ? source.feeStats
        : source.url
          ? await this.rpcCall(source.url, 'getFeeStats', name, report.issues)
          : undefined;
    if (source.feeStats === undefined && !source.url) {
      report.issues.push({
        kind: 'missing-field',
        provider: name,
        field: 'feeStats',
        message: `Provider ${name} has neither a URL nor a feeStats fixture`,
      });
    }

    const versionRaw =
      source.versionInfo !== undefined
        ? source.versionInfo
        : source.url
          ? await this.rpcCall(source.url, 'getVersionInfo', name, report.issues)
          : undefined;
    if (source.versionInfo === undefined && !source.url) {
      report.issues.push({
        kind: 'missing-field',
        provider: name,
        field: 'versionInfo',
        message: `Provider ${name} has neither a URL nor a versionInfo fixture`,
      });
    }

    if (feeStatsRaw !== undefined) {
      const summary = validateFeeStats(feeStatsRaw, name, report.issues);
      if (summary) report.feeStats = summary;
    }

    if (versionRaw !== undefined) {
      const version = validateVersionInfo(
        versionRaw,
        name,
        requiredProtocolVersion,
        report.issues,
        report.deprecationNotes,
      );
      if (version) report.versionInfo = version;
    }

    report.ok = report.issues.length === 0;
    return report;
  }

  private async rpcCall(
    url: string,
    method: 'getFeeStats' | 'getVersionInfo',
    provider: string,
    issues: RpcMatrixIssue[],
  ): Promise<unknown> {
    let response: Response;
    try {
      response = await this.fetchImpl(url, {
        method: 'POST',
        headers: { 'content-type': 'application/json', ...this.headers },
        body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params: [] }),
        signal: AbortSignal.timeout(this.timeoutMs),
      });
    } catch (error) {
      issues.push({
        kind: 'network-error',
        provider,
        field: method,
        message: `Could not reach ${url} for ${method}: ${errorMessage(error)}`,
      });
      return undefined;
    }

    let payload: unknown;
    try {
      payload = await response.json();
    } catch (error) {
      issues.push({
        kind: 'invalid-response',
        provider,
        field: method,
        message: `${method} returned invalid JSON: ${errorMessage(error)}`,
      });
      return undefined;
    }

    if (!response.ok) {
      issues.push({
        kind: 'network-error',
        provider,
        field: method,
        message: `${method} returned HTTP ${response.status}`,
      });
      return undefined;
    }

    if (!isRecord(payload)) {
      issues.push({
        kind: 'invalid-response',
        provider,
        field: method,
        message: `${method} response is not a JSON object`,
      });
      return undefined;
    }

    if (payload.error !== undefined) {
      const rpcError = isRecord(payload.error) ? payload.error : {};
      const code = rpcError.code !== undefined ? String(rpcError.code) : 'unknown';
      const message =
        typeof rpcError.message === 'string' ? rpcError.message : 'unknown JSON-RPC error';
      issues.push({
        kind: 'rpc-error',
        provider,
        field: method,
        message: `${method} JSON-RPC error ${code}: ${message}`,
      });
      return undefined;
    }

    if (payload.result === undefined) {
      issues.push({
        kind: 'invalid-response',
        provider,
        field: method,
        message: `${method} response has no result field`,
      });
      return undefined;
    }

    return payload.result;
  }
}

function validateFeeStats(
  raw: unknown,
  provider: string,
  issues: RpcMatrixIssue[],
): FeeStatsSummary | undefined {
  if (!isRecord(raw)) {
    issues.push({
      kind: 'invalid-response',
      provider,
      field: 'feeStats',
      message: 'getFeeStats result is not an object',
    });
    return undefined;
  }

  if (raw.ledgerCount !== undefined) {
    validateLedgerCount(raw.ledgerCount, 'ledgerCount', provider, issues);
  }

  const soroban = validateFeeDistribution(
    raw.sorobanInclusionFee,
    'sorobanInclusionFee',
    provider,
    issues,
  );
  const inclusion = validateFeeDistribution(raw.inclusionFee, 'inclusionFee', provider, issues);

  if (!soroban || !inclusion) return undefined;
  return { sorobanInclusionFee: soroban, inclusionFee: inclusion };
}

function validateFeeDistribution(
  raw: unknown,
  label: string,
  provider: string,
  issues: RpcMatrixIssue[],
): FeeDistributionSummary | undefined {
  if (!isRecord(raw)) {
    issues.push({
      kind: 'missing-field',
      provider,
      field: label,
      message: `${label} is missing or not an object`,
    });
    return undefined;
  }

  const values = new Map<string, bigint>();
  const strings = new Map<string, string>();
  let complete = true;

  for (const field of FEE_FIELDS) {
    const value = raw[field];
    if (value === undefined) {
      complete = false;
      issues.push({
        kind: 'missing-field',
        provider,
        field: `${label}.${field}`,
        message: `${label}.${field} is missing`,
      });
      continue;
    }
    if (typeof value !== 'string' || !/^(0|[1-9]\d*)$/.test(value)) {
      complete = false;
      issues.push({
        kind: 'invalid-fee-format',
        provider,
        field: `${label}.${field}`,
        expected: 'non-negative integer string',
        actual: String(value),
        message: `${label}.${field} must be a non-negative integer string in stroops`,
      });
      continue;
    }
    values.set(field, BigInt(value));
    strings.set(field, value);
  }

  for (let i = 1; i < FEE_MONOTONIC_ORDER.length; i++) {
    const previousField = FEE_MONOTONIC_ORDER[i - 1] as string;
    const field = FEE_MONOTONIC_ORDER[i] as string;
    const previous = values.get(previousField);
    const current = values.get(field);
    if (previous === undefined || current === undefined) continue;
    if (current < previous) {
      issues.push({
        kind: 'non-monotonic',
        provider,
        field: `${label}.${field}`,
        expected: `>= ${previousField} (${previous.toString()})`,
        actual: current.toString(),
        message: `${label}.${field} (${current.toString()}) is less than ${label}.${previousField} (${previous.toString()})`,
      });
    }
  }

  const min = values.get('min');
  const mode = values.get('mode');
  const max = values.get('max');
  if (min !== undefined && mode !== undefined && max !== undefined) {
    if (mode < min || mode > max) {
      issues.push({
        kind: 'non-monotonic',
        provider,
        field: `${label}.mode`,
        expected: `${min.toString()}..${max.toString()}`,
        actual: mode.toString(),
        message: `${label}.mode (${mode.toString()}) is outside min..max`,
      });
    }
  }

  let ledgerCount: number | undefined;
  if (raw.ledgerCount !== undefined) {
    ledgerCount = validateLedgerCount(raw.ledgerCount, `${label}.ledgerCount`, provider, issues);
  }

  if (!complete) return undefined;
  return {
    min: strings.get('min') as string,
    mode: strings.get('mode') as string,
    p50: strings.get('p50') as string,
    p95: strings.get('p95') as string,
    p99: strings.get('p99') as string,
    max: strings.get('max') as string,
    ...(ledgerCount !== undefined ? { ledgerCount } : {}),
  };
}

function validateLedgerCount(
  value: unknown,
  field: string,
  provider: string,
  issues: RpcMatrixIssue[],
): number | undefined {
  let parsed: number | undefined;
  if (typeof value === 'number' && Number.isInteger(value)) parsed = value;
  else if (typeof value === 'string' && /^(0|[1-9]\d*)$/.test(value)) parsed = Number(value);

  if (parsed === undefined || parsed < 0 || parsed > 100_000) {
    issues.push({
      kind: 'invalid-ledger-count',
      provider,
      field,
      expected: 'integer between 0 and 100000',
      actual: String(value),
      message: `${field} must be an integer between 0 and 100000`,
    });
    return undefined;
  }
  return parsed;
}

function validateVersionInfo(
  raw: unknown,
  provider: string,
  requiredProtocolVersion: number,
  issues: RpcMatrixIssue[],
  deprecationNotes: string[],
): VersionInfoSummary | undefined {
  if (!isRecord(raw)) {
    issues.push({
      kind: 'invalid-response',
      provider,
      field: 'versionInfo',
      message: 'getVersionInfo result is not an object',
    });
    return undefined;
  }

  const fields = [
    ['version', 'version'],
    ['commit_hash', 'commitHash'],
    ['captive_core_version', 'captiveCoreVersion'],
    ['protocol_version', 'protocolVersion'],
  ] as const;

  let sawSnake = false;
  let sawCamel = false;
  const selected: Record<string, unknown> = {};

  for (const [snake, camel] of fields) {
    const sameName = snake === camel;
    const hasSnake = raw[snake] !== undefined;
    const hasCamel = !sameName && raw[camel] !== undefined;
    if (!sameName) {
      if (hasSnake) sawSnake = true;
      if (hasCamel) sawCamel = true;
    }

    if (hasSnake && hasCamel && String(raw[snake]) !== String(raw[camel])) {
      issues.push({
        kind: 'variant-mismatch',
        provider,
        field: snake,
        expected: String(raw[snake]),
        actual: String(raw[camel]),
        message: `${snake} and ${camel} disagree`,
      });
    }

    if (hasSnake) {
      selected[snake] = raw[snake];
    } else if (hasCamel) {
      selected[snake] = raw[camel];
      deprecationNotes.push(
        `Provider ${provider} returns camelCase "${camel}"; "${snake}" is the preferred RPC v22/v23 field name.`,
      );
    } else {
      issues.push({
        kind: 'missing-field',
        provider,
        field: snake,
        message: `getVersionInfo is missing required field ${snake} (or ${camel})`,
      });
    }
  }

  let fieldStyle: VersionFieldStyle = 'unknown';
  if (sawSnake && sawCamel) fieldStyle = 'mixed';
  else if (sawCamel) fieldStyle = 'camelCase';
  else if (sawSnake) fieldStyle = 'snake_case';

  const version = selected.version;
  if (version !== undefined) {
    if (typeof version !== 'string' || !isSemver(version)) {
      issues.push({
        kind: 'invalid-semver',
        provider,
        field: 'version',
        actual: String(version),
        message: 'getVersionInfo.version must be a valid semver string',
      });
    }
  }

  const commitHash = selected.commit_hash;
  if (commitHash !== undefined) {
    if (typeof commitHash !== 'string' || !/^[0-9a-fA-F]{7,64}$/.test(commitHash)) {
      issues.push({
        kind: 'invalid-commit-hash',
        provider,
        field: 'commit_hash',
        actual: String(commitHash),
        message: 'getVersionInfo.commit_hash must be a 7-64 character hex string',
      });
    }
  }

  const captiveCoreVersion = selected.captive_core_version;
  if (captiveCoreVersion !== undefined) {
    if (typeof captiveCoreVersion !== 'string' || !isSemver(captiveCoreVersion)) {
      issues.push({
        kind: 'invalid-semver',
        provider,
        field: 'captive_core_version',
        actual: String(captiveCoreVersion),
        message: 'getVersionInfo.captive_core_version must be a valid semver string',
      });
    }
  }

  const protocolRaw = selected.protocol_version;
  let protocolVersion: number | undefined;
  if (protocolRaw !== undefined) {
    protocolVersion = parseProtocolVersion(protocolRaw);
    if (protocolVersion === undefined) {
      issues.push({
        kind: 'invalid-protocol-version',
        provider,
        field: 'protocol_version',
        expected: 'non-negative integer',
        actual: String(protocolRaw),
        message: 'getVersionInfo.protocol_version must be a non-negative integer',
      });
    } else if (requiredProtocolVersion > 0 && protocolVersion < requiredProtocolVersion) {
      issues.push({
        kind: 'protocol-too-old',
        provider,
        field: 'protocol_version',
        expected: requiredProtocolVersion,
        actual: protocolVersion,
        message: `Provider protocol_version ${protocolVersion} is older than required ${requiredProtocolVersion}`,
      });
    }
  }

  if (
    typeof version !== 'string' ||
    !isSemver(version) ||
    typeof commitHash !== 'string' ||
    !/^[0-9a-fA-F]{7,64}$/.test(commitHash) ||
    typeof captiveCoreVersion !== 'string' ||
    !isSemver(captiveCoreVersion) ||
    protocolVersion === undefined
  ) {
    return undefined;
  }

  return {
    version,
    commitHash,
    captiveCoreVersion,
    protocolVersion,
    fieldStyle,
  };
}

function parseProtocolVersion(value: unknown): number | undefined {
  if (typeof value === 'number' && Number.isInteger(value) && value >= 0) return value;
  if (typeof value === 'string' && /^(0|[1-9]\d*)$/.test(value)) return Number(value);
  return undefined;
}

function isSemver(value: string): boolean {
  return /^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/.test(
    value,
  );
}

function isRecord(value: unknown): value is JsonRecord {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function isNonEmptyString(value: unknown): value is string {
  return typeof value === 'string' && value.trim().length > 0;
}

function providerNameFromUrl(url: string | undefined): string {
  if (!url) return 'unknown-provider';
  try {
    return new URL(url).host;
  } catch {
    return url;
  }
}

function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

function escapeCell(value: string): string {
  return value.replace(/\\/g, '\\\\').replace(/\|/g, '\\|').replace(/\n/g, ' ');
}

/** Multi-provider compatibility and fee-percentile comparison table in Markdown. */
export function renderFeeVersionMarkdown(report: RpcFeeVersionMatrixReport): string {
  const lines: string[] = [];
  lines.push('# Soroban RPC fee and version compatibility matrix');
  lines.push('');
  lines.push(`- Status: **${report.ok ? 'PASS' : 'FAIL'}**`);
  lines.push(`- Required protocol version: \`${report.requiredProtocolVersion}\``);
  lines.push(
    `- Soroban features: ${
      report.requiredFeatures.length > 0
        ? report.requiredFeatures.map((feature) => `\`${feature}\``).join(', ')
        : 'none'
    }`,
  );
  lines.push('');
  lines.push('## Provider compatibility');
  lines.push('');
  lines.push('| Provider | Status | Version | Protocol | Captive Core | Field style | Commit |');
  lines.push('| --- | --- | --- | --- | --- | --- | --- |');
  for (const provider of report.providers) {
    const version = provider.versionInfo;
    lines.push(
      `| ${escapeCell(provider.name)} | ${provider.ok ? 'PASS' : 'FAIL'} | ${
        version ? escapeCell(version.version) : '—'
      } | ${version ? version.protocolVersion : '—'} | ${
        version ? escapeCell(version.captiveCoreVersion) : '—'
      } | ${version ? version.fieldStyle : '—'} | ${
        version ? escapeCell(version.commitHash) : '—'
      } |`,
    );
  }
  lines.push('');
  lines.push('## Fee percentile comparison');
  lines.push('');
  lines.push('| Provider | Fee bucket | min | mode | p50 | p95 | p99 | max | ledgerCount |');
  lines.push('| --- | --- | --- | --- | --- | --- | --- | --- | --- |');
  for (const provider of report.providers) {
    if (!provider.feeStats) {
      lines.push(`| ${escapeCell(provider.name)} | — | — | — | — | — | — | — | — |`);
      continue;
    }
    for (const [bucket, stats] of [
      ['sorobanInclusionFee', provider.feeStats.sorobanInclusionFee],
      ['inclusionFee', provider.feeStats.inclusionFee],
    ] as const) {
      lines.push(
        `| ${escapeCell(provider.name)} | ${bucket} | ${stats.min} | ${stats.mode} | ${stats.p50} | ${stats.p95} | ${stats.p99} | ${stats.max} | ${
          stats.ledgerCount !== undefined ? stats.ledgerCount : '—'
        } |`,
      );
    }
  }
  lines.push('');
  lines.push('## Issues and notes');
  lines.push('');
  let anyNotes = false;
  for (const provider of report.providers) {
    for (const issue of provider.issues) {
      anyNotes = true;
      lines.push(
        `- **${escapeCell(provider.name)}** \`${issue.kind}\`${
          issue.field ? ` (${issue.field})` : ''
        }: ${escapeCell(issue.message)}`,
      );
    }
    for (const note of provider.deprecationNotes) {
      anyNotes = true;
      lines.push(`- **${escapeCell(provider.name)}** note: ${escapeCell(note)}`);
    }
  }
  if (!anyNotes) lines.push('- None.');
  lines.push('');
  return lines.join('\n');
}

export function renderFeeVersionJson(report: RpcFeeVersionMatrixReport): string {
  return `${JSON.stringify(report, null, 2)}\n`;
}

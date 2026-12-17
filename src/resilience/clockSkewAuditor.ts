/**
 * Clock-skew and NTP time-drift auditor for SEP-10 challenges and JWTs.
 *
 * SEP-10 challenge transactions carry short `TimeBounds`, and SEP-10 JWTs
 * carry `iat`, `nbf`, and `exp` claims. A server whose clock drifts from UTC
 * can reject valid clients, or widen replay exposure with loose windows.
 */
import { Keypair, TransactionBuilder } from '@stellar/stellar-base';

export type ClockSkewSeverity = 'error' | 'warning' | 'info';

export interface ClockSkewFinding {
  rule: string;
  severity: ClockSkewSeverity;
  message: string;
  suggestion?: string;
}

export interface TimeBounds {
  minTime: number;
  maxTime: number;
}

export interface JwtClaims {
  iat?: number;
  nbf?: number;
  exp?: number;
}

export interface ClockSkewAuditorOptions {
  /** Reference clock in milliseconds since the epoch. Used for deterministic tests. */
  now?: () => number;
  fetchImpl?: typeof fetch;
  /** Drift above this many seconds emits a warning. Default: 5. */
  warnThresholdSeconds?: number;
  /** Drift above this many seconds emits an error. Default: 30. */
  errorThresholdSeconds?: number;
  /** Challenge windows shorter than this many seconds warn. Default: 60. */
  shortWindowSeconds?: number;
  /** Challenge windows longer than this many seconds warn. Default: 900. */
  longWindowSeconds?: number;
  /** Allowed future skew for JWT iat/nbf claims. Default: 5. */
  jwtToleranceSeconds?: number;
}

export interface ClockSkewAuditInput {
  domain: string;
  /** Optional compact JWT to audit alongside the SEP-10 challenge. */
  jwt?: string;
}

export interface ClockSkewReport {
  domain: string;
  /** Best estimate of server clock minus reference clock, in seconds. */
  serverOffsetSeconds: number | null;
  /** Offset derived from the HTTP `Date` header, in seconds. */
  dateHeaderOffsetSeconds: number | null;
  /** Offset derived from the challenge `timeBounds.minTime`, in seconds. */
  challengeOffsetSeconds: number | null;
  /** Round-trip time of the measured challenge request, in seconds. */
  rttSeconds: number | null;
  timeBounds: TimeBounds | null;
  findings: ClockSkewFinding[];
  ok: boolean;
}

export const CLOCK_SKEW_RULES = {
  drift: 'resilience/clock-drift',
  shortWindow: 'resilience/sep10-window-short',
  longWindow: 'resilience/sep10-window-long',
  invalidWindow: 'resilience/sep10-window-invalid',
  jwtFuture: 'resilience/jwt-timestamp-future',
  jwtExpired: 'resilience/jwt-timestamp-expired',
  unreachable: 'resilience/clock-skew-unreachable',
  jwtMalformed: 'resilience/jwt-malformed',
} as const;

function messageOf(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

/** Decodes the payload of a compact JWT without verifying its signature. */
export function decodeJwtClaims(token: string): JwtClaims | null {
  const parts = token.split('.');
  if (parts.length !== 3) return null;
  const payload = parts[1];
  if (payload === undefined || payload === '') return null;
  try {
    const json = Buffer.from(payload, 'base64url').toString('utf8');
    const decoded: unknown = JSON.parse(json);
    if (typeof decoded !== 'object' || decoded === null || Array.isArray(decoded)) return null;
    const record = decoded as Record<string, unknown>;
    const claims: JwtClaims = {};
    for (const key of ['iat', 'nbf', 'exp'] as const) {
      const value = record[key];
      if (typeof value === 'number' && Number.isFinite(value)) claims[key] = value;
    }
    return claims;
  } catch {
    return null;
  }
}

/** Decodes SEP-10 challenge TimeBounds from base64 transaction envelope XDR. */
export function decodeChallengeTimeBounds(
  transactionXdr: string,
  networkPassphrase: string,
): TimeBounds | null {
  try {
    const transaction = TransactionBuilder.fromXDR(transactionXdr, networkPassphrase);
    const bounds = 'timeBounds' in transaction ? transaction.timeBounds : undefined;
    if (bounds === undefined) return null;
    return { minTime: Number(bounds.minTime), maxTime: Number(bounds.maxTime) };
  } catch {
    return null;
  }
}

export class ClockSkewToleranceAuditor {
  private readonly now: () => number;
  private readonly fetchImpl: typeof fetch;
  private readonly warnThresholdSeconds: number;
  private readonly errorThresholdSeconds: number;
  private readonly shortWindowSeconds: number;
  private readonly longWindowSeconds: number;
  private readonly jwtToleranceSeconds: number;

  constructor(options: ClockSkewAuditorOptions = {}) {
    this.now = options.now ?? (() => Date.now());
    this.fetchImpl = options.fetchImpl ?? fetch;
    this.warnThresholdSeconds = options.warnThresholdSeconds ?? 5;
    this.errorThresholdSeconds = options.errorThresholdSeconds ?? 30;
    this.shortWindowSeconds = options.shortWindowSeconds ?? 60;
    this.longWindowSeconds = options.longWindowSeconds ?? 900;
    this.jwtToleranceSeconds = options.jwtToleranceSeconds ?? 5;
  }

  /**
   * Estimates the server clock offset from an HTTP `Date` header.
   *
   * The header has one-second precision, so the elapsed time is split in half
   * (RTT/2) and compared against the midpoint of the local request window.
   * Returns seconds (server minus reference), or null for an invalid header.
   */
  estimateOffsetFromDateHeader(
    dateHeader: string | null,
    sentAtMs: number,
    receivedAtMs: number,
  ): number | null {
    if (dateHeader === null || dateHeader.trim() === '') return null;
    const serverMs = Date.parse(dateHeader);
    if (Number.isNaN(serverMs)) return null;
    const midpointMs = (sentAtMs + receivedAtMs) / 2;
    return (serverMs - midpointMs) / 1000;
  }

  /** Estimates server offset from a challenge `minTime` (epoch seconds). */
  estimateOffsetFromChallengeMinTime(
    minTimeSeconds: number,
    sentAtMs: number,
    receivedAtMs: number,
  ): number {
    const midpointMs = (sentAtMs + receivedAtMs) / 2;
    return minTimeSeconds - midpointMs / 1000;
  }

  /** Flags drifting clocks above the configured warning and error thresholds. */
  checkClockDrift(offsetSeconds: number): ClockSkewFinding[] {
    const magnitude = Math.abs(offsetSeconds);
    if (magnitude > this.errorThresholdSeconds) {
      return [
        {
          rule: CLOCK_SKEW_RULES.drift,
          severity: 'error',
          message: `Server clock is off by ${offsetSeconds.toFixed(1)}s (error threshold ${this.errorThresholdSeconds}s)`,
          suggestion:
            'Sync the anchor server clock with NTP and allow small clock-skew leeway in SEP-10 validation.',
        },
      ];
    }
    if (magnitude > this.warnThresholdSeconds) {
      return [
        {
          rule: CLOCK_SKEW_RULES.drift,
          severity: 'warning',
          message: `Server clock is off by ${offsetSeconds.toFixed(1)}s (warning threshold ${this.warnThresholdSeconds}s)`,
          suggestion: 'Monitor NTP synchronization for the anchor server.',
        },
      ];
    }
    return [];
  }

  /** Validates that a SEP-10 TimeBounds window is neither too short nor too long. */
  checkChallengeWindow(minTimeSeconds: number, maxTimeSeconds: number): ClockSkewFinding[] {
    if (!Number.isFinite(minTimeSeconds) || !Number.isFinite(maxTimeSeconds)) {
      return [
        {
          rule: CLOCK_SKEW_RULES.invalidWindow,
          severity: 'error',
          message: 'SEP-10 challenge has non-numeric TimeBounds',
          suggestion: 'Ensure the challenge transaction sets finite minTime and maxTime values.',
        },
      ];
    }

    const duration = maxTimeSeconds - minTimeSeconds;
    if (duration <= 0) {
      return [
        {
          rule: CLOCK_SKEW_RULES.invalidWindow,
          severity: 'error',
          message: `SEP-10 challenge has an empty validity window (${duration}s)`,
          suggestion: 'Set maxTime greater than minTime on the challenge transaction.',
        },
      ];
    }

    const findings: ClockSkewFinding[] = [];
    if (duration < this.shortWindowSeconds) {
      findings.push({
        rule: CLOCK_SKEW_RULES.shortWindow,
        severity: 'warning',
        message: `SEP-10 challenge window is ${duration}s, below ${this.shortWindowSeconds}s`,
        suggestion:
          'Use at least a 60-second challenge window so mobile clients with small clock skew can sign.',
      });
    }
    if (duration > this.longWindowSeconds) {
      findings.push({
        rule: CLOCK_SKEW_RULES.longWindow,
        severity: 'warning',
        message: `SEP-10 challenge window is ${duration}s, above ${this.longWindowSeconds}s`,
        suggestion: 'Shorten the challenge window to reduce replay exposure.',
      });
    }
    return findings;
  }

  /** Audits JWT `iat`, `nbf`, and `exp` claims against a reference time. */
  auditJwtClaims(claims: JwtClaims, referenceTimeSeconds: number): ClockSkewFinding[] {
    const findings: ClockSkewFinding[] = [];
    const tolerance = this.jwtToleranceSeconds;

    if (claims.iat !== undefined && claims.iat > referenceTimeSeconds + tolerance) {
      findings.push({
        rule: CLOCK_SKEW_RULES.jwtFuture,
        severity: 'warning',
        message: `JWT iat is ${(claims.iat - referenceTimeSeconds).toFixed(1)}s in the future`,
        suggestion: 'Sync the server clock with NTP so tokens are not future-dated for clients.',
      });
    }
    if (claims.nbf !== undefined && claims.nbf > referenceTimeSeconds + tolerance) {
      findings.push({
        rule: CLOCK_SKEW_RULES.jwtFuture,
        severity: 'warning',
        message: `JWT nbf is ${(claims.nbf - referenceTimeSeconds).toFixed(1)}s in the future`,
        suggestion: 'Issue nbf at or before the current server time to avoid strict-client rejections.',
      });
    }
    if (claims.exp !== undefined && claims.exp < referenceTimeSeconds) {
      findings.push({
        rule: CLOCK_SKEW_RULES.jwtExpired,
        severity: 'warning',
        message: `JWT exp is ${(referenceTimeSeconds - claims.exp).toFixed(1)}s in the past`,
        suggestion: 'Issue tokens with an expiration time after the current server time.',
      });
    }
    if (
      claims.exp !== undefined &&
      claims.nbf !== undefined &&
      claims.exp <= claims.nbf
    ) {
      findings.push({
        rule: CLOCK_SKEW_RULES.jwtFuture,
        severity: 'warning',
        message: 'JWT exp must be greater than nbf',
        suggestion: 'Set exp later than nbf when minting the token.',
      });
    }
    return findings;
  }

  /** Audits a live anchor domain's clock offset and SEP-10 challenge window. */
  async audit(input: ClockSkewAuditInput): Promise<ClockSkewReport> {
    const { domain } = input;
    const findings: ClockSkewFinding[] = [];
    const url = `https://${domain}/auth?account=${Keypair.random().publicKey()}`;

    let response: Response;
    const sentAtMs = this.now();
    try {
      response = await this.fetchImpl(url, { headers: { Accept: 'application/json' } });
    } catch (error) {
      return {
        domain,
        serverOffsetSeconds: null,
        dateHeaderOffsetSeconds: null,
        challengeOffsetSeconds: null,
        rttSeconds: null,
        timeBounds: null,
        findings: [
          {
            rule: CLOCK_SKEW_RULES.unreachable,
            severity: 'error',
            message: `Could not reach SEP-10 endpoint at https://${domain}/auth: ${messageOf(error)}`,
            suggestion: 'Confirm the anchor serves GET /auth for SEP-10.',
          },
        ],
        ok: false,
      };
    }
    const receivedAtMs = this.now();
    const rttSeconds = (receivedAtMs - sentAtMs) / 1000;

    const dateHeaderOffsetSeconds = this.estimateOffsetFromDateHeader(
      response.headers.get('date'),
      sentAtMs,
      receivedAtMs,
    );

    let timeBounds: TimeBounds | null = null;
    let challengeOffsetSeconds: number | null = null;

    if (!response.ok) {
      findings.push({
        rule: CLOCK_SKEW_RULES.unreachable,
        severity: 'error',
        message: `SEP-10 endpoint returned HTTP ${response.status}`,
        suggestion: 'Confirm the anchor exposes a working GET /auth challenge endpoint.',
      });
    } else {
      try {
        const body: unknown = await response.json();
        if (typeof body === 'object' && body !== null && !Array.isArray(body)) {
          const record = body as Record<string, unknown>;
          const transaction = record.transaction;
          const passphrase = record.network_passphrase;
          if (typeof transaction === 'string' && typeof passphrase === 'string') {
            timeBounds = decodeChallengeTimeBounds(transaction, passphrase);
          }
        }
      } catch {
        // A malformed challenge body is reported as unreachable below.
      }

      if (timeBounds !== null) {
        challengeOffsetSeconds = this.estimateOffsetFromChallengeMinTime(
          timeBounds.minTime,
          sentAtMs,
          receivedAtMs,
        );
        findings.push(...this.checkChallengeWindow(timeBounds.minTime, timeBounds.maxTime));
      } else {
        findings.push({
          rule: CLOCK_SKEW_RULES.unreachable,
          severity: 'error',
          message: 'SEP-10 response did not contain a valid challenge transaction',
          suggestion: 'Return JSON with a base64 XDR `transaction` and `network_passphrase`.',
        });
      }
    }

    const serverOffsetSeconds =
      dateHeaderOffsetSeconds ?? challengeOffsetSeconds;

    if (serverOffsetSeconds !== null) {
      findings.push(...this.checkClockDrift(serverOffsetSeconds));
    }

    if (input.jwt !== undefined) {
      const claims = decodeJwtClaims(input.jwt);
      if (claims === null) {
        findings.push({
          rule: CLOCK_SKEW_RULES.jwtMalformed,
          severity: 'warning',
          message: 'JWT could not be decoded; expected a compact three-part token',
          suggestion: 'Pass the compact JWS returned by the anchor.',
        });
      } else {
        findings.push(...this.auditJwtClaims(claims, this.now() / 1000));
      }
    }

    return {
      domain,
      serverOffsetSeconds,
      dateHeaderOffsetSeconds,
      challengeOffsetSeconds,
      rttSeconds,
      timeBounds,
      findings,
      ok: !findings.some((finding) => finding.severity === 'error'),
    };
  }
}

/** Parses and runs `stellar-toml-lint audit-clock-skew --domain <domain>`. */
export async function runClockSkewCli(
  argv: string[],
  deps: { fetchImpl?: typeof fetch; now?: () => number } = {},
): Promise<number> {
  let domain: string | undefined;
  let jwt: string | undefined;
  let json = false;

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i] as string;
    if (arg === '--domain' || arg === '-d') {
      const value = argv[++i];
      if (value === undefined || value.startsWith('-')) {
        process.stderr.write('audit-clock-skew: --domain expects a domain.\n');
        return 2;
      }
      domain = value;
    } else if (arg === '--jwt') {
      const value = argv[++i];
      if (value === undefined) {
        process.stderr.write('audit-clock-skew: --jwt expects a token.\n');
        return 2;
      }
      jwt = value;
    } else if (arg === '--json') {
      json = true;
    } else if (arg === '--help' || arg === '-h') {
      process.stdout.write(
        'USAGE\n  stellar-toml-lint audit-clock-skew --domain <domain> [--jwt <token>] [--json]\n',
      );
      return 0;
    } else {
      process.stderr.write(`audit-clock-skew: unknown argument "${arg}".\n`);
      return 2;
    }
  }

  if (domain === undefined) {
    process.stderr.write('audit-clock-skew: --domain is required.\n');
    return 2;
  }

  const auditor = new ClockSkewToleranceAuditor({
    ...(deps.fetchImpl !== undefined ? { fetchImpl: deps.fetchImpl } : {}),
    ...(deps.now !== undefined ? { now: deps.now } : {}),
  });
  const report = await auditor.audit({ domain, ...(jwt !== undefined ? { jwt } : {}) });

  if (json) {
    process.stdout.write(JSON.stringify(report, null, 2) + '\n');
  } else {
    const offset =
      report.serverOffsetSeconds === null
        ? 'unknown'
        : `${report.serverOffsetSeconds.toFixed(1)}s`;
    const lines = [
      `Clock-skew audit for ${report.domain}`,
      `  Server clock offset: ${offset}`,
      `  Round-trip time: ${report.rttSeconds === null ? 'unknown' : `${report.rttSeconds.toFixed(3)}s`}`,
    ];
    for (const finding of report.findings) {
      lines.push(`  [${finding.severity}] ${finding.rule}: ${finding.message}`);
    }
    if (report.findings.length === 0) lines.push('  No clock-skew issues found.');
    process.stdout.write(lines.join('\n') + '\n');
  }

  return report.ok ? 0 : 1;
}

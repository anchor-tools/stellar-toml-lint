/**
 * IETF Idempotency-Key safety verifier for SEP-6 and SEP-31 POST endpoints.
 *
 * Retried POST requests after a timeout must not create duplicate financial
 * transactions. This verifier exercises the three canonical invariants against
 * a sandbox or local mock endpoint: identical replay, payload mismatch
 * conflict, and concurrent in-flight collision.
 */
import { randomUUID } from 'node:crypto';

export interface IdempotencyCheck {
  name: 'identical-replay' | 'payload-mismatch' | 'concurrent-collision';
  passed: boolean;
  rule: string;
  severity: 'error' | 'warning';
  message: string;
}

export interface IdempotencyFinding {
  rule: string;
  severity: 'error' | 'warning';
  message: string;
  suggestion?: string;
}

export interface IdempotencyReport {
  url: string;
  checks: IdempotencyCheck[];
  findings: IdempotencyFinding[];
  ok: boolean;
}

export interface IdempotencyVerifierOptions {
  fetchImpl?: typeof fetch;
  /** Key generator; defaults to a random UUIDv4. */
  keyGenerator?: () => string;
  /** Base JSON body sent to the endpoint. */
  baseBody?: Record<string, unknown>;
}

export interface IdempotencyRunOptions {
  /** Must be true to allow non-localhost endpoints. */
  sandbox?: boolean;
}

export const IDEMPOTENCY_RULES = {
  replay: 'resilience/idempotency-identical-replay',
  payloadConflict: 'resilience/idempotency-payload-conflict',
  concurrent: 'resilience/idempotency-concurrent-collision',
  headerEcho: 'resilience/idempotency-header-echo',
  keyFormat: 'resilience/idempotency-key-format',
  guardrail: 'resilience/idempotency-sandbox-required',
  unreachable: 'resilience/idempotency-unreachable',
} as const;

const UUID_V4 = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;

/** Returns true for a UUIDv4 or a high-entropy string suitable as a key. */
export function isValidIdempotencyKey(key: string): boolean {
  if (UUID_V4.test(key)) return true;
  if (key.length < 16) return false;
  // Reject obvious low-entropy values (single repeated character or a simple run).
  if (new Set(key).size < 4) return false;
  const hasLetter = /[a-zA-Z]/.test(key);
  const hasDigit = /[0-9]/.test(key);
  const hasSymbol = /[^a-zA-Z0-9]/.test(key);
  const classes = Number(hasLetter) + Number(hasDigit) + Number(hasSymbol);
  return classes >= 2 || /^[0-9a-f]{32,}$/i.test(key);
}

/** Returns true when the URL host is localhost or a loopback address. */
export function isLocalhostUrl(url: string): boolean {
  try {
    const hostname = new URL(url).hostname.toLowerCase().replace(/^\[|\]$/g, '');
    return (
      hostname === 'localhost' ||
      hostname.endsWith('.localhost') ||
      hostname === '127.0.0.1' ||
      hostname === '::1' ||
      hostname === '0.0.0.0'
    );
  } catch {
    return false;
  }
}

interface ParsedResponse {
  status: number;
  body: Record<string, unknown> | null;
}

async function readResponse(response: Response): Promise<ParsedResponse> {
  let body: Record<string, unknown> | null = null;
  try {
    const parsed: unknown = await response.json();
    if (typeof parsed === 'object' && parsed !== null && !Array.isArray(parsed)) {
      body = parsed as Record<string, unknown>;
    }
  } catch {
    body = null;
  }
  return { status: response.status, body };
}

function idOf(response: ParsedResponse): string | null {
  if (response.body === null) return null;
  const candidate =
    response.body.id ??
    response.body.transaction_id ??
    response.body.transfer_id ??
    response.body.withdrawal_id;
  return typeof candidate === 'string' || typeof candidate === 'number'
    ? String(candidate)
    : null;
}

export class IdempotencyKeyVerifier {
  private readonly fetchImpl: typeof fetch;
  private readonly keyGenerator: () => string;
  private readonly baseBody: Record<string, unknown>;

  constructor(options: IdempotencyVerifierOptions = {}) {
    this.fetchImpl = options.fetchImpl ?? fetch;
    this.keyGenerator = options.keyGenerator ?? (() => randomUUID());
    this.baseBody = options.baseBody ?? { amount: '10.00', asset_code: 'USDC' };
  }

  private keyFormatFinding(key: string): IdempotencyFinding[] {
    if (isValidIdempotencyKey(key)) return [];
    return [
      {
        rule: IDEMPOTENCY_RULES.keyFormat,
        severity: 'warning',
        message: `Generated Idempotency-Key "${key}" looks low-entropy or is not a UUIDv4`,
        suggestion: 'Use a UUIDv4 or a high-entropy random string of at least 16 characters.',
      },
    ];
  }

  private headerEchoFindings(
    key: string,
    response: Response,
    replayed: boolean,
  ): IdempotencyFinding[] {
    const findings: IdempotencyFinding[] = [];
    const echoed = response.headers.get('idempotency-key');
    if (echoed === null || echoed !== key) {
      findings.push({
        rule: IDEMPOTENCY_RULES.headerEcho,
        severity: 'warning',
        message:
          echoed === null
            ? 'Response did not echo the Idempotency-Key header'
            : `Response echoed Idempotency-Key "${echoed}" instead of "${key}"`,
        suggestion: 'Echo the request Idempotency-Key header in every response.',
      });
    }
    if (replayed && response.headers.get('idempotent-replayed')?.toLowerCase() !== 'true') {
      findings.push({
        rule: IDEMPOTENCY_RULES.headerEcho,
        severity: 'warning',
        message: 'Replayed response did not include Idempotent-Replayed: true',
        suggestion: 'Mark replayed responses with the Idempotent-Replayed header.',
      });
    }
    return findings;
  }

  private async post(
    url: string,
    key: string,
    body: Record<string, unknown>,
  ): Promise<{ response: Response; parsed: ParsedResponse }> {
    const response = await this.fetchImpl(url, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Accept: 'application/json',
        'Idempotency-Key': key,
      },
      body: JSON.stringify(body),
    });
    const parsed = await readResponse(response);
    return { response, parsed };
  }

  /** Runs all three idempotency invariants against one endpoint. */
  async verify(url: string, options: IdempotencyRunOptions = {}): Promise<IdempotencyReport> {
    if (!isLocalhostUrl(url) && options.sandbox !== true) {
      throw new Error(
        `Refusing to send POST requests to non-localhost URL "${url}" without --sandbox.`,
      );
    }

    const checks: IdempotencyCheck[] = [];
    const findings: IdempotencyFinding[] = [];

    const key = this.keyGenerator();
    findings.push(...this.keyFormatFinding(key));

    let first: ParsedResponse;
    let firstResponse: Response;
    try {
      const sent = await this.post(url, key, this.baseBody);
      first = sent.parsed;
      firstResponse = sent.response;
    } catch (error) {
      const detail = error instanceof Error ? error.message : String(error);
      const message = `Could not reach ${url}: ${detail}`;
      checks.push({
        name: 'identical-replay',
        passed: false,
        rule: IDEMPOTENCY_RULES.unreachable,
        severity: 'error',
        message,
      });
      findings.push({
        rule: IDEMPOTENCY_RULES.unreachable,
        severity: 'error',
        message,
        suggestion: 'Confirm the sandbox endpoint is running and reachable.',
      });
      return { url, checks, findings, ok: false };
    }

    // 1. Identical replay must return the original record unchanged.
    try {
      const replay = await this.post(url, key, this.baseBody);
      const replayResponse = replay.response;
      const replayParsed = replay.parsed;

      findings.push(...this.headerEchoFindings(key, firstResponse, false));
      findings.push(...this.headerEchoFindings(key, replayResponse, true));

      const firstId = idOf(first);
      const replayId = idOf(replayParsed);
      const replayOk =
        first.status >= 200 &&
        first.status < 300 &&
        replayParsed.status >= 200 &&
        replayParsed.status < 300 &&
        (firstId === null || replayId === null || firstId === replayId);

      const message = replayOk
        ? `Identical replay returned the same record (${firstId ?? 'no id'})`
        : `Identical replay returned a different result (first ${first.status}/${firstId ?? 'no id'}, replay ${replayParsed.status}/${replayId ?? 'no id'})`;

      checks.push({
        name: 'identical-replay',
        passed: replayOk,
        rule: IDEMPOTENCY_RULES.replay,
        severity: replayOk ? 'warning' : 'error',
        message,
      });
      if (!replayOk) {
        findings.push({
          rule: IDEMPOTENCY_RULES.replay,
          severity: 'error',
          message,
          suggestion:
            'Store the response keyed by Idempotency-Key and return it for identical replays.',
        });
      }
    } catch (error) {
      const detail = error instanceof Error ? error.message : String(error);
      checks.push({
        name: 'identical-replay',
        passed: false,
        rule: IDEMPOTENCY_RULES.unreachable,
        severity: 'error',
        message: `Replay request failed: ${detail}`,
      });
      findings.push({
        rule: IDEMPOTENCY_RULES.unreachable,
        severity: 'error',
        message: `Replay request failed: ${detail}`,
      });
    }

    // 2. Reusing the key with a changed payload must be rejected with 409/422.
    try {
      const changedBody = {
        ...this.baseBody,
        amount: this.baseBody.amount === '10.00' ? '99.00' : '10.00',
      };
      const mismatch = await this.post(url, key, changedBody);
      const conflict = mismatch.parsed.status === 409 || mismatch.parsed.status === 422;
      const message = conflict
        ? `Payload mismatch was rejected with HTTP ${mismatch.parsed.status}`
        : `Payload mismatch was not rejected with 409/422 (got HTTP ${mismatch.parsed.status})`;

      checks.push({
        name: 'payload-mismatch',
        passed: conflict,
        rule: IDEMPOTENCY_RULES.payloadConflict,
        severity: conflict ? 'warning' : 'error',
        message,
      });
      if (!conflict) {
        findings.push({
          rule: IDEMPOTENCY_RULES.payloadConflict,
          severity: 'error',
          message,
          suggestion:
            'Reject a reused Idempotency-Key with a different request body using HTTP 409 or 422.',
        });
      }
    } catch (error) {
      const detail = error instanceof Error ? error.message : String(error);
      checks.push({
        name: 'payload-mismatch',
        passed: false,
        rule: IDEMPOTENCY_RULES.unreachable,
        severity: 'error',
        message: `Payload mismatch request failed: ${detail}`,
      });
      findings.push({
        rule: IDEMPOTENCY_RULES.unreachable,
        severity: 'error',
        message: `Payload mismatch request failed: ${detail}`,
      });
    }

    // 3. Concurrent requests with the same key must serialize or return 409.
    try {
      const concurrentKey = this.keyGenerator();
      findings.push(...this.keyFormatFinding(concurrentKey));
      const [a, b] = await Promise.all([
        this.post(url, concurrentKey, this.baseBody),
        this.post(url, concurrentKey, this.baseBody),
      ]);
      const aParsed = a.parsed;
      const bParsed = b.parsed;
      const statuses = [aParsed.status, bParsed.status];
      const aId = idOf(aParsed);
      const bId = idOf(bParsed);
      const bothOk = statuses.every((status) => status >= 200 && status < 300);
      const hasConflict = statuses.includes(409);
      const serializedSameId = bothOk && (aId === null || bId === null || aId === bId);
      const passed = hasConflict || serializedSameId;

      const message = passed
        ? `Concurrent requests serialized safely (statuses ${statuses.join(', ')})`
        : `Concurrent requests raced into duplicate records (statuses ${statuses.join(', ')}, ids ${aId ?? 'none'} vs ${bId ?? 'none'})`;

      checks.push({
        name: 'concurrent-collision',
        passed,
        rule: IDEMPOTENCY_RULES.concurrent,
        severity: passed ? 'warning' : 'error',
        message,
      });
      if (!passed) {
        findings.push({
          rule: IDEMPOTENCY_RULES.concurrent,
          severity: 'error',
          message,
          suggestion:
            'Serialize in-flight requests with the same Idempotency-Key or return 409 Conflict.',
        });
      }
    } catch (error) {
      const detail = error instanceof Error ? error.message : String(error);
      checks.push({
        name: 'concurrent-collision',
        passed: false,
        rule: IDEMPOTENCY_RULES.unreachable,
        severity: 'error',
        message: `Concurrent request failed: ${detail}`,
      });
      findings.push({
        rule: IDEMPOTENCY_RULES.unreachable,
        severity: 'error',
        message: `Concurrent request failed: ${detail}`,
      });
    }

    return {
      url,
      checks,
      findings,
      ok: !findings.some((finding) => finding.severity === 'error'),
    };
  }
}

/** Parses and runs `stellar-toml-lint audit-idempotency --url <url> [--sandbox]`. */
export async function runIdempotencyCli(
  argv: string[],
  deps: { fetchImpl?: typeof fetch; keyGenerator?: () => string } = {},
): Promise<number> {
  let url: string | undefined;
  let sandbox = false;
  let json = false;

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i] as string;
    if (arg === '--url' || arg === '-u') {
      const value = argv[++i];
      if (value === undefined || value.startsWith('-')) {
        process.stderr.write('audit-idempotency: --url expects a value.\n');
        return 2;
      }
      url = value;
    } else if (arg === '--sandbox') {
      sandbox = true;
    } else if (arg === '--json') {
      json = true;
    } else if (arg === '--help' || arg === '-h') {
      process.stdout.write(
        'USAGE\n  stellar-toml-lint audit-idempotency --url <url> [--sandbox] [--json]\n',
      );
      return 0;
    } else {
      process.stderr.write(`audit-idempotency: unknown argument "${arg}".\n`);
      return 2;
    }
  }

  if (url === undefined) {
    process.stderr.write('audit-idempotency: --url is required.\n');
    return 2;
  }
  try {
    new URL(url);
  } catch {
    process.stderr.write('audit-idempotency: --url must be a valid URL.\n');
    return 2;
  }

  const verifier = new IdempotencyKeyVerifier({
    ...(deps.fetchImpl !== undefined ? { fetchImpl: deps.fetchImpl } : {}),
    ...(deps.keyGenerator !== undefined ? { keyGenerator: deps.keyGenerator } : {}),
  });

  let report: IdempotencyReport;
  try {
    report = await verifier.verify(url, { sandbox });
  } catch (error) {
    process.stderr.write(`${error instanceof Error ? error.message : String(error)}\n`);
    return 2;
  }

  if (json) {
    process.stdout.write(JSON.stringify(report, null, 2) + '\n');
  } else {
    const lines = [`Idempotency audit for ${report.url}`];
    for (const check of report.checks) {
      lines.push(`  [${check.passed ? 'PASS' : 'FAIL'}] ${check.name}: ${check.message}`);
    }
    for (const finding of report.findings) {
      lines.push(`  [${finding.severity}] ${finding.rule}: ${finding.message}`);
    }
    if (report.findings.length === 0) lines.push('  No idempotency issues found.');
    process.stdout.write(lines.join('\n') + '\n');
  }

  return report.ok ? 0 : 1;
}

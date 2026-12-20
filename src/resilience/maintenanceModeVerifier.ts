/**
 * Scheduled maintenance-mode and graceful-degradation verifier.
 *
 * During database upgrades, protocol migrations or bank-rail maintenance
 * windows an anchor should return HTTP 503 Service Unavailable with a strict
 * RFC 9110 `Retry-After` value, `Cache-Control: no-store`, preserved CORS
 * headers and a structured JSON body. Wallets then retry politely instead of
 * receiving raw Nginx 502 HTML pages or hammering the service on
 * `Retry-After: 0`. The `/.well-known/stellar.toml` file must stay HTTP 200 so
 * clients can still discover the anchor and its status page.
 */

import { parse as parseToml } from 'smol-toml';
import { errorMessage, fetchWithTimeout, isRecord } from '../protocols/verifierSupport.js';

export type MaintenanceFindingCode =
  | 'maintenance/invalid-domain'
  | 'maintenance/invalid-url'
  | 'maintenance/unreachable'
  | 'maintenance/well-known-unavailable'
  | 'maintenance/well-known-invalid-toml'
  | 'maintenance/unexpected-status'
  | 'maintenance/html-error-page'
  | 'maintenance/missing-retry-after'
  | 'maintenance/invalid-retry-after'
  | 'maintenance/retry-after-zero'
  | 'maintenance/retry-after-past'
  | 'maintenance/missing-no-store'
  | 'maintenance/missing-cors'
  | 'maintenance/cors-mismatch'
  | 'maintenance/invalid-json'
  | 'maintenance/invalid-body'
  | 'maintenance/status-page-unavailable';

export type MaintenanceFindingSeverity = 'error' | 'warning' | 'info';

export interface MaintenanceFinding {
  code: MaintenanceFindingCode;
  severity: MaintenanceFindingSeverity;
  message: string;
  endpoint?: string;
  header?: string;
  field?: string;
  status?: number;
  value?: string;
}

export type RetryAfterReason = 'missing' | 'invalid' | 'zero' | 'past';

export interface RetryAfterParseResult {
  present: boolean;
  valid: boolean;
  kind?: 'delta-seconds' | 'http-date';
  seconds?: number;
  date?: string;
  timestamp?: number;
  reason?: RetryAfterReason;
  message: string;
}

export interface WellKnownCheck {
  url: string;
  ok: boolean;
  status?: number;
  maintenanceTable: boolean;
  links: string[];
  findings: MaintenanceFinding[];
}

export interface MaintenanceEndpointCheck {
  url: string;
  ok: boolean;
  status?: number;
  retryAfter?: RetryAfterParseResult;
  cacheControl?: string;
  corsAllowOrigin?: string;
  body?: unknown;
  maintenanceUntil?: string;
  findings: MaintenanceFinding[];
}

export interface StatusPageCheck {
  url: string;
  ok: boolean;
  status?: number;
  findings: MaintenanceFinding[];
}

export interface MaintenanceAuditReport {
  ok: boolean;
  domain: string;
  baseUrl: string;
  wellKnown: WellKnownCheck;
  endpoints: MaintenanceEndpointCheck[];
  statusPages: StatusPageCheck[];
  findings: MaintenanceFinding[];
  summary: string;
}

export interface MaintenanceModeVerifierOptions {
  domain?: string;
  /**
   * Explicit maintenance endpoints to probe. When omitted, transactional SEP
   * server URLs are discovered from `/.well-known/stellar.toml`.
   */
  endpoints?: readonly string[];
  /** Explicit status page URL to check in addition to links in stellar.toml. */
  statusPageUrl?: string;
  /** Expected `Access-Control-Allow-Origin` value on the 503 response. */
  corsOrigin?: string;
  /** Sent as the `Origin` request header to elicit CORS response headers. */
  origin?: string;
  headers?: Record<string, string>;
  timeoutMs?: number;
  /** Fixed clock for deterministic Retry-After/date validation. */
  now?: Date;
}

const MONTHS = [
  'Jan',
  'Feb',
  'Mar',
  'Apr',
  'May',
  'Jun',
  'Jul',
  'Aug',
  'Sep',
  'Oct',
  'Nov',
  'Dec',
] as const;
const IMF_FIXDATE =
  /^(Mon|Tue|Wed|Thu|Fri|Sat|Sun), (\d{2}) (Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) (\d{4}) (\d{2}):(\d{2}):(\d{2}) GMT$/;

/** Parses an IMF-fixdate exactly, rejecting wrong weekdays and rolled-over dates. */
function parseImfFixdate(value: string): number | undefined {
  const match = IMF_FIXDATE.exec(value);
  if (match === null) return undefined;
  const day = Number(match[2]);
  const month = MONTHS.indexOf(match[3] as (typeof MONTHS)[number]);
  const year = Number(match[4]);
  const hour = Number(match[5]);
  const minute = Number(match[6]);
  const second = Number(match[7]);
  const timestamp = Date.UTC(year, month, day, hour, minute, second);
  const date = new Date(timestamp);
  if (date.getUTCFullYear() !== year) return undefined;
  if (date.toUTCString() !== value) return undefined;
  return timestamp;
}

/**
 * Strict RFC 9110 §10.2.3 `Retry-After` parser.
 *
 * Accepts only non-negative decimal delta-seconds or IMF-fixdate values in the
 * future. Zero seconds and past/current dates are syntactically valid but are
 * reported as unsafe so callers can flag retry storms.
 */
export function parseRetryAfter(
  value: string | null | undefined,
  now: Date = new Date(),
): RetryAfterParseResult {
  if (value === null || value === undefined || value.trim().length === 0) {
    return {
      present: false,
      valid: false,
      reason: 'missing',
      message: 'Retry-After header is missing.',
    };
  }
  const raw = value.trim();
  if (/^\d+$/.test(raw)) {
    const seconds = Number(raw);
    if (!Number.isSafeInteger(seconds)) {
      return {
        present: true,
        valid: false,
        kind: 'delta-seconds',
        reason: 'invalid',
        message: `Retry-After value "${raw}" exceeds the supported integer range.`,
      };
    }
    if (seconds === 0) {
      return {
        present: true,
        valid: false,
        kind: 'delta-seconds',
        seconds,
        reason: 'zero',
        message: 'Retry-After: 0 triggers instant thundering-herd retries.',
      };
    }
    return {
      present: true,
      valid: true,
      kind: 'delta-seconds',
      seconds,
      message: `Retry-After asks clients to wait ${seconds} second(s).`,
    };
  }

  const timestamp = parseImfFixdate(raw);
  if (timestamp === undefined) {
    return {
      present: true,
      valid: false,
      reason: 'invalid',
      message:
        `Retry-After "${raw}" must be non-negative delta-seconds or an ` +
        'IMF-fixdate such as "Sun, 20 Dec 2026 12:00:00 GMT".',
    };
  }
  const date = new Date(timestamp).toUTCString();
  if (timestamp <= now.getTime()) {
    return {
      present: true,
      valid: false,
      kind: 'http-date',
      date,
      timestamp,
      reason: 'past',
      message: `Retry-After HTTP-date "${raw}" is not in the future.`,
    };
  }
  return {
    present: true,
    valid: true,
    kind: 'http-date',
    date,
    timestamp,
    message: `Retry-After asks clients to wait until ${date}.`,
  };
}

function normalizeBaseUrl(input: string): URL | undefined {
  const trimmed = input.trim();
  if (trimmed.length === 0) return undefined;
  const candidate = /^[a-z][a-z0-9+.-]*:\/\//i.test(trimmed) ? trimmed : `https://${trimmed}`;
  try {
    const parsed = new URL(candidate);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return undefined;
    return new URL(parsed.origin);
  } catch {
    return undefined;
  }
}

function resolveHttpUrl(value: string, baseUrl: string): string | undefined {
  try {
    const parsed = new URL(value, baseUrl);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return undefined;
    return parsed.toString();
  } catch {
    return undefined;
  }
}

function isUrlLike(value: string): boolean {
  return /^https?:\/\//i.test(value);
}

function appendPath(baseUrl: string, suffix: string): string {
  const url = new URL(baseUrl);
  const trimmedPath = url.pathname.replace(/\/+$/, '');
  const suffixPath = `/${suffix}`;
  url.pathname = trimmedPath.endsWith(suffixPath) ? trimmedPath : `${trimmedPath}${suffixPath}`;
  url.search = '';
  url.hash = '';
  return url.toString();
}

interface TomlDiscovery {
  endpoints: string[];
  statusPageLinks: string[];
  hasMaintenanceTable: boolean;
}

function collectUrlLikeStrings(value: unknown, out: string[], baseUrl: string): void {
  if (typeof value === 'string') {
    const trimmed = value.trim();
    if (isUrlLike(trimmed)) {
      const resolved = resolveHttpUrl(trimmed, baseUrl);
      if (resolved !== undefined && !out.includes(resolved)) out.push(resolved);
    }
    return;
  }
  if (Array.isArray(value)) {
    for (const item of value) collectUrlLikeStrings(item, out, baseUrl);
    return;
  }
  if (isRecord(value)) {
    for (const item of Object.values(value)) collectUrlLikeStrings(item, out, baseUrl);
  }
}

function discoverFromToml(text: string, baseUrl: string): TomlDiscovery | undefined {
  let document: Record<string, unknown>;
  try {
    document = parseToml(text) as Record<string, unknown>;
  } catch {
    return undefined;
  }
  const endpoints: string[] = [];
  const statusPageLinks: string[] = [];

  const pushServer = (key: string, suffix?: string): void => {
    const value = document[key];
    if (typeof value !== 'string') return;
    const resolved = resolveHttpUrl(value, baseUrl);
    if (resolved === undefined) return;
    const endpoint = suffix === undefined ? resolved : appendPath(resolved, suffix);
    if (!endpoints.includes(endpoint)) endpoints.push(endpoint);
  };

  pushServer('TRANSFER_SERVER', 'transactions');
  pushServer('TRANSFER_SERVER_SEP0024', 'transactions');
  pushServer('DIRECT_PAYMENT_SERVER', 'transactions');
  pushServer('ANCHOR_QUOTE_SERVER', 'prices');
  pushServer('WEB_AUTH_ENDPOINT');
  pushServer('KYC_SERVER', 'customer');

  for (const key of ['STATUS_PAGE', 'status_page', 'STATUS_PAGE_URL', 'status_page_url']) {
    const value = document[key];
    if (typeof value === 'string') collectUrlLikeStrings(value, statusPageLinks, baseUrl);
  }

  const maintenance = document['MAINTENANCE'] ?? document['maintenance'];
  collectUrlLikeStrings(maintenance, statusPageLinks, baseUrl);
  return {
    endpoints,
    statusPageLinks,
    hasMaintenanceTable: isRecord(maintenance),
  };
}

type FetchResult = { ok: true; response: Response } | { ok: false; error: string };

interface WellKnownOutcome {
  check: WellKnownCheck;
  discovery?: TomlDiscovery;
}

export class MaintenanceModeVerifier {
  constructor(
    private readonly fetchImpl: typeof fetch = fetch,
    private readonly options: MaintenanceModeVerifierOptions = {},
  ) {}

  async verify(domain: string = this.options.domain ?? ''): Promise<MaintenanceAuditReport> {
    const base = normalizeBaseUrl(domain);
    if (base === undefined) return this.invalidDomainReport(domain);
    const baseUrl = base.toString();
    const now = this.options.now ?? new Date();

    const wellKnownOutcome = await this.checkWellKnown(baseUrl);
    const endpointResolution = this.resolveEndpoints(baseUrl, wellKnownOutcome.discovery);
    const endpoints: MaintenanceEndpointCheck[] = [];
    for (const url of endpointResolution.urls) {
      endpoints.push(await this.checkEndpoint(url, now));
    }

    const statusPages: StatusPageCheck[] = [];
    const statusCandidates = [
      ...new Set([
        ...(wellKnownOutcome.discovery?.statusPageLinks ?? []),
        ...(this.options.statusPageUrl !== undefined ? [this.options.statusPageUrl] : []),
      ]),
    ];
    for (const raw of statusCandidates) {
      const resolved = resolveHttpUrl(raw, baseUrl);
      if (resolved === undefined) {
        const finding: MaintenanceFinding = {
          code: 'maintenance/invalid-url',
          severity: 'error',
          message: `Status-page link "${raw}" is not a valid HTTP(S) URL.`,
          endpoint: raw,
        };
        statusPages.push({ url: raw, ok: false, findings: [finding] });
        continue;
      }
      statusPages.push(await this.checkStatusPage(resolved));
    }

    const findings: MaintenanceFinding[] = [
      ...wellKnownOutcome.check.findings,
      ...endpointResolution.findings,
      ...endpoints.flatMap((check) => check.findings),
      ...statusPages.flatMap((check) => check.findings),
    ];
    const ok = !findings.some((finding) => finding.severity === 'error');
    const summary = ok
      ? `Maintenance-mode compliance verified for ${baseUrl} across ${endpoints.length} endpoint(s).`
      : `${findings.length} maintenance-mode finding(s) detected for ${baseUrl}.`;
    return {
      ok,
      domain: base.host,
      baseUrl,
      wellKnown: wellKnownOutcome.check,
      endpoints,
      statusPages,
      findings,
      summary,
    };
  }

  private invalidDomainReport(domain: string): MaintenanceAuditReport {
    const finding: MaintenanceFinding = {
      code: 'maintenance/invalid-domain',
      severity: 'error',
      message: `Invalid maintenance audit domain "${domain}"; provide a hostname or HTTP(S) URL.`,
    };
    return {
      ok: false,
      domain,
      baseUrl: '',
      wellKnown: {
        url: '',
        ok: false,
        maintenanceTable: false,
        links: [],
        findings: [],
      },
      endpoints: [],
      statusPages: [],
      findings: [finding],
      summary: 'Maintenance audit requires a valid HTTP(S) domain.',
    };
  }

  private requestHeaders(accept: string): Record<string, string> {
    return {
      accept,
      origin: this.options.origin ?? 'https://stellar.org',
      ...(this.options.headers ?? {}),
    };
  }

  private async fetchSafe(url: string, headers: Record<string, string>): Promise<FetchResult> {
    try {
      const response = await fetchWithTimeout(
        this.fetchImpl,
        url,
        { method: 'GET', headers, redirect: 'follow' },
        this.options.timeoutMs ?? 5000,
      );
      return { ok: true, response };
    } catch (error) {
      return { ok: false, error: errorMessage(error) };
    }
  }

  private async checkWellKnown(baseUrl: string): Promise<WellKnownOutcome> {
    const url = new URL('/.well-known/stellar.toml', baseUrl).toString();
    const fetched = await this.fetchSafe(url, this.requestHeaders('text/plain'));
    if (!fetched.ok) {
      const finding: MaintenanceFinding = {
        code: 'maintenance/unreachable',
        severity: 'error',
        message: `Could not fetch ${url}: ${fetched.error}`,
        endpoint: url,
      };
      return {
        check: { url, ok: false, maintenanceTable: false, links: [], findings: [finding] },
      };
    }
    const status = fetched.response.status;
    if (status !== 200) {
      const finding: MaintenanceFinding = {
        code: 'maintenance/well-known-unavailable',
        severity: 'error',
        message:
          `/.well-known/stellar.toml returned HTTP ${status} at ${url}; ` +
          'it must remain HTTP 200 while SEP services are in maintenance.',
        endpoint: url,
        status,
      };
      return {
        check: {
          url,
          ok: false,
          status,
          maintenanceTable: false,
          links: [],
          findings: [finding],
        },
      };
    }
    const text = await fetched.response.text();
    const discovery = discoverFromToml(text, baseUrl);
    if (discovery === undefined) {
      const finding: MaintenanceFinding = {
        code: 'maintenance/well-known-invalid-toml',
        severity: 'warning',
        message:
          `/.well-known/stellar.toml at ${url} returned HTTP 200 but could not be ` +
          'parsed as TOML; service and status-page links were not discovered.',
        endpoint: url,
      };
      return {
        check: {
          url,
          ok: true,
          status,
          maintenanceTable: false,
          links: [],
          findings: [finding],
        },
      };
    }
    return {
      check: {
        url,
        ok: true,
        status,
        maintenanceTable: discovery.hasMaintenanceTable,
        links: discovery.statusPageLinks,
        findings: [],
      },
      discovery,
    };
  }

  private resolveEndpoints(
    baseUrl: string,
    discovery: TomlDiscovery | undefined,
  ): { urls: string[]; findings: MaintenanceFinding[] } {
    const urls: string[] = [];
    const findings: MaintenanceFinding[] = [];
    const explicit = this.options.endpoints ?? [];
    if (explicit.length > 0) {
      for (const endpoint of explicit) {
        const resolved = resolveHttpUrl(endpoint, baseUrl);
        if (resolved === undefined) {
          findings.push({
            code: 'maintenance/invalid-url',
            severity: 'error',
            message: `Maintenance endpoint "${endpoint}" is not a valid HTTP(S) URL.`,
            endpoint,
          });
        } else if (!urls.includes(resolved)) {
          urls.push(resolved);
        }
      }
      return { urls, findings };
    }
    if (discovery !== undefined && discovery.endpoints.length > 0) {
      for (const endpoint of discovery.endpoints) urls.push(endpoint);
      return { urls, findings };
    }
    urls.push(new URL('/transactions', baseUrl).toString());
    return { urls, findings };
  }

  private async checkEndpoint(url: string, now: Date): Promise<MaintenanceEndpointCheck> {
    const findings: MaintenanceFinding[] = [];
    const fetched = await this.fetchSafe(url, this.requestHeaders('application/json'));
    if (!fetched.ok) {
      const finding: MaintenanceFinding = {
        code: 'maintenance/unreachable',
        severity: 'error',
        message: `Could not fetch maintenance endpoint ${url}: ${fetched.error}`,
        endpoint: url,
      };
      return { url, ok: false, findings: [finding] };
    }
    const response = fetched.response;
    const status = response.status;
    const retryAfterHeader = response.headers.get('retry-after');
    const cacheControl = response.headers.get('cache-control');
    const allowOrigin = response.headers.get('access-control-allow-origin');
    const text = await response.text();
    const trimmed = text.trim();
    const contentType = response.headers.get('content-type') ?? '';
    const isHtml =
      /text\/html/i.test(contentType) ||
      /^<!doctype html/i.test(trimmed) ||
      /^<html[\s>]/i.test(trimmed);

    if (status !== 503) {
      if (isHtml) {
        findings.push({
          code: 'maintenance/html-error-page',
          severity: 'error',
          message:
            `Expected HTTP 503 maintenance JSON from ${url} but received an HTML ` +
            `error page (HTTP ${status}).`,
          endpoint: url,
          status,
        });
      } else {
        findings.push({
          code: 'maintenance/unexpected-status',
          severity: 'error',
          message: `Expected HTTP 503 Service Unavailable from ${url} but received HTTP ${status}.`,
          endpoint: url,
          status,
        });
      }
      return {
        url,
        ok: false,
        status,
        cacheControl: cacheControl ?? undefined,
        corsAllowOrigin: allowOrigin ?? undefined,
        findings,
      };
    }

    if (isHtml) {
      findings.push({
        code: 'maintenance/html-error-page',
        severity: 'error',
        message: `HTTP 503 response from ${url} returned an HTML error page instead of structured JSON.`,
        endpoint: url,
        status,
      });
    }

    const retryAfter = parseRetryAfter(retryAfterHeader, now);
    if (!retryAfter.valid) {
      const code: MaintenanceFindingCode =
        retryAfter.reason === 'missing'
          ? 'maintenance/missing-retry-after'
          : retryAfter.reason === 'zero'
            ? 'maintenance/retry-after-zero'
            : retryAfter.reason === 'past'
              ? 'maintenance/retry-after-past'
              : 'maintenance/invalid-retry-after';
      findings.push({
        code,
        severity: 'error',
        message: retryAfter.message,
        endpoint: url,
        status,
        header: 'retry-after',
        ...(retryAfterHeader !== null ? { value: retryAfterHeader } : {}),
      });
    }

    const directives = (cacheControl ?? '')
      .split(',')
      .map((directive) => (directive.trim().toLowerCase().split('=')[0] as string).trim());
    if (!directives.includes('no-store')) {
      findings.push({
        code: 'maintenance/missing-no-store',
        severity: 'error',
        message:
          cacheControl === null
            ? 'Maintenance response is missing Cache-Control: no-store.'
            : `Maintenance response Cache-Control "${cacheControl}" does not include no-store.`,
        endpoint: url,
        status,
        header: 'cache-control',
        ...(cacheControl !== null ? { value: cacheControl } : {}),
      });
    }

    if (allowOrigin === null || allowOrigin.trim().length === 0) {
      findings.push({
        code: 'maintenance/missing-cors',
        severity: 'error',
        message:
          `HTTP 503 response from ${url} dropped Access-Control-Allow-Origin; ` +
          'browsers will hide the maintenance payload.',
        endpoint: url,
        status,
        header: 'access-control-allow-origin',
      });
    } else if (
      this.options.corsOrigin !== undefined &&
      allowOrigin.trim() !== this.options.corsOrigin
    ) {
      findings.push({
        code: 'maintenance/cors-mismatch',
        severity: 'error',
        message:
          `Access-Control-Allow-Origin is "${allowOrigin}" on ${url}, ` +
          `expected "${this.options.corsOrigin}".`,
        endpoint: url,
        status,
        header: 'access-control-allow-origin',
        value: allowOrigin,
      });
    }

    let parsedBody: unknown;
    let bodyParsed = false;
    if (!isHtml) {
      if (trimmed.length === 0) {
        findings.push({
          code: 'maintenance/invalid-json',
          severity: 'error',
          message: `HTTP 503 response from ${url} has an empty body; expected maintenance JSON.`,
          endpoint: url,
          status,
        });
      } else {
        try {
          parsedBody = JSON.parse(trimmed);
          bodyParsed = true;
        } catch (error) {
          findings.push({
            code: 'maintenance/invalid-json',
            severity: 'error',
            message: `HTTP 503 response from ${url} is not valid JSON: ${errorMessage(error)}`,
            endpoint: url,
            status,
          });
        }
      }
    }

    let maintenanceUntil: string | undefined;
    if (bodyParsed) {
      if (!isRecord(parsedBody)) {
        findings.push({
          code: 'maintenance/invalid-body',
          severity: 'error',
          message:
            'Maintenance JSON body must be an object with "error" and ' +
            '"maintenance_until" string fields.',
          endpoint: url,
          status,
          field: 'body',
        });
      } else {
        const errorField = parsedBody['error'];
        const until = parsedBody['maintenance_until'];
        if (typeof errorField !== 'string' || errorField.trim().length === 0) {
          findings.push({
            code: 'maintenance/invalid-body',
            severity: 'error',
            message: 'Maintenance JSON body field "error" must be a non-empty string.',
            endpoint: url,
            status,
            field: 'error',
          });
        }
        if (typeof until !== 'string' || until.trim().length === 0) {
          findings.push({
            code: 'maintenance/invalid-body',
            severity: 'error',
            message:
              'Maintenance JSON body field "maintenance_until" must be an ISO timestamp string.',
            endpoint: url,
            status,
            field: 'maintenance_until',
          });
        } else if (!Number.isFinite(Date.parse(until))) {
          findings.push({
            code: 'maintenance/invalid-body',
            severity: 'error',
            message: `Maintenance JSON body "maintenance_until" is not a valid timestamp: "${until}".`,
            endpoint: url,
            status,
            field: 'maintenance_until',
          });
        } else {
          maintenanceUntil = until;
        }
      }
    }

    return {
      url,
      ok: findings.length === 0,
      status,
      retryAfter,
      cacheControl: cacheControl ?? undefined,
      corsAllowOrigin: allowOrigin ?? undefined,
      body: parsedBody,
      maintenanceUntil,
      findings,
    };
  }

  private async checkStatusPage(url: string): Promise<StatusPageCheck> {
    const fetched = await this.fetchSafe(
      url,
      this.requestHeaders('text/html,application/json;q=0.9,*/*;q=0.8'),
    );
    if (!fetched.ok) {
      const finding: MaintenanceFinding = {
        code: 'maintenance/status-page-unavailable',
        severity: 'error',
        message: `Status page ${url} could not be reached: ${fetched.error}`,
        endpoint: url,
      };
      return { url, ok: false, findings: [finding] };
    }
    const status = fetched.response.status;
    if (status >= 400) {
      const finding: MaintenanceFinding = {
        code: 'maintenance/status-page-unavailable',
        severity: 'error',
        message: `Status page ${url} returned HTTP ${status}.`,
        endpoint: url,
        status,
      };
      return { url, ok: false, status, findings: [finding] };
    }
    return { url, ok: true, status, findings: [] };
  }
}

export async function auditMaintenance(
  domain: string,
  fetchImpl: typeof fetch = fetch,
  options: Omit<MaintenanceModeVerifierOptions, 'domain'> = {},
): Promise<MaintenanceAuditReport> {
  return new MaintenanceModeVerifier(fetchImpl, { ...options, domain }).verify();
}

/** Human-readable rendering for the `audit-maintenance` CLI command. */
export function renderMaintenanceReport(report: MaintenanceAuditReport): string {
  const lines: string[] = [];
  lines.push(`Maintenance-mode audit — ${report.domain || '(invalid domain)'}`);
  const wellKnownStatus =
    report.wellKnown.status !== undefined ? `HTTP ${report.wellKnown.status}` : 'unavailable';
  lines.push(`well-known: ${report.wellKnown.url || '(not checked)'} -> ${wellKnownStatus}`);
  if (report.wellKnown.maintenanceTable) {
    lines.push('stellar.toml declares a [MAINTENANCE] table.');
  }
  for (const check of report.endpoints) {
    lines.push(
      `endpoint ${check.url}: ${check.status !== undefined ? `HTTP ${check.status}` : 'unreachable'} ` +
        `(${check.ok ? 'ok' : 'fail'})`,
    );
    if (check.retryAfter !== undefined) {
      lines.push(`  retry-after: ${check.retryAfter.valid ? 'valid' : 'invalid'}`);
    }
  }
  if (report.statusPages.length > 0) {
    lines.push(
      `status pages: ${report.statusPages
        .map((page) => `${page.url} (${page.status ?? 'unreachable'})`)
        .join(', ')}`,
    );
  }
  if (report.findings.length === 0) {
    lines.push('No maintenance-mode issues found.');
  } else {
    lines.push(`Findings (${report.findings.length}):`);
    for (const finding of report.findings) {
      lines.push(`  [${finding.severity}] ${finding.code}: ${finding.message}`);
    }
  }
  lines.push(`Result: ${report.ok ? 'pass' : 'fail'}`);
  return `${lines.join('\n')}\n`;
}

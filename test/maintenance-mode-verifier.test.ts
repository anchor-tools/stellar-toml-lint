import { describe, expect, it } from 'vitest';
import {
  MaintenanceModeVerifier,
  auditMaintenance,
  parseRetryAfter,
  renderMaintenanceReport,
  type MaintenanceAuditReport,
} from '../src/resilience/maintenanceModeVerifier.js';

const NOW = new Date('2026-12-20T00:00:00Z');
const FUTURE_DATE = new Date(NOW.getTime() + 60 * 60 * 1000).toUTCString();
const PAST_DATE = new Date(NOW.getTime() - 60 * 1000).toUTCString();

const COMPLIANT_BODY = JSON.stringify({
  error: 'Database upgrade in progress',
  maintenance_until: '2026-12-20T02:00:00Z',
});

function jsonResponse(body: unknown, status = 200, headers: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json', ...headers },
  });
}

function maintenanceResponse(headers: Record<string, string> = {}): Response {
  return new Response(COMPLIANT_BODY, {
    status: 503,
    headers: {
      'content-type': 'application/json',
      'retry-after': '120',
      'cache-control': 'no-store',
      'access-control-allow-origin': 'https://wallet.example',
      ...headers,
    },
  });
}

interface RecordedCall {
  url: string;
  headers: Record<string, string>;
}

function mockFetch(
  handler: (url: URL, headers: Record<string, string>) => Response | Promise<Response>,
): { fetchImpl: typeof fetch; calls: RecordedCall[] } {
  const calls: RecordedCall[] = [];
  const fetchImpl = (async (input: string | URL | Request, init?: RequestInit) => {
    const raw =
      typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
    const headers = (init?.headers ?? {}) as Record<string, string>;
    calls.push({ url: raw, headers });
    return handler(new URL(raw), headers);
  }) as unknown as typeof fetch;
  return { fetchImpl, calls };
}

const WELL_KNOWN_TOML = `TRANSFER_SERVER = "https://anchor.test/sep6"
TRANSFER_SERVER_SEP0024 = "https://anchor.test/sep24/"
ANCHOR_QUOTE_SERVER = "https://anchor.test/quote"
STATUS_PAGE = "https://status.anchor.test"
[MAINTENANCE]
enabled = true
retries = 3
message = "Database upgrade"
status_page = "https://status.anchor.test/incidents"
links = ["https://status.anchor.test", "https://status.anchor.test/incidents", "https://status.anchor.test/rss", "not-a-url"]
nested = { url = "https://status.anchor.test/nested" }
`;

describe('parseRetryAfter', () => {
  it('accepts non-negative delta-seconds and rejects zero or overflow', () => {
    expect(parseRetryAfter('120', NOW)).toMatchObject({
      present: true,
      valid: true,
      kind: 'delta-seconds',
      seconds: 120,
      message: 'Retry-After asks clients to wait 120 second(s).',
    });
    expect(parseRetryAfter(' 7 ', NOW)).toMatchObject({ valid: true, seconds: 7 });

    expect(parseRetryAfter('0', NOW)).toMatchObject({
      present: true,
      valid: false,
      kind: 'delta-seconds',
      seconds: 0,
      reason: 'zero',
    });
    expect(parseRetryAfter('9'.repeat(400), NOW)).toMatchObject({
      present: true,
      valid: false,
      kind: 'delta-seconds',
      reason: 'invalid',
    });
    expect(parseRetryAfter('1.5', NOW)).toMatchObject({
      present: true,
      valid: false,
      reason: 'invalid',
    });
  });

  it('treats null, undefined, and blank values as missing', () => {
    expect(parseRetryAfter(null, NOW)).toMatchObject({ present: false, reason: 'missing' });
    expect(parseRetryAfter(undefined, NOW)).toMatchObject({ present: false, reason: 'missing' });
    expect(parseRetryAfter('   ', NOW)).toMatchObject({ present: false, reason: 'missing' });
  });

  it('accepts future IMF-fixdate values and rejects past or malformed dates', () => {
    const future = parseRetryAfter(FUTURE_DATE, NOW);
    expect(future).toMatchObject({
      present: true,
      valid: true,
      kind: 'http-date',
      date: FUTURE_DATE,
      message: `Retry-After asks clients to wait until ${FUTURE_DATE}.`,
    });
    expect(future.timestamp).toBe(NOW.getTime() + 60 * 60 * 1000);

    const dynamicFuture = new Date(Date.now() + 60 * 60 * 1000).toUTCString();
    expect(parseRetryAfter(dynamicFuture).valid).toBe(true);

    expect(parseRetryAfter(PAST_DATE, NOW)).toMatchObject({
      present: true,
      valid: false,
      kind: 'http-date',
      reason: 'past',
    });
    expect(parseRetryAfter(FUTURE_DATE.replace('GMT', '+0000'), NOW)).toMatchObject({
      reason: 'invalid',
    });
    expect(parseRetryAfter('Mon, 20 Dec 2026 01:00:00 GMT', NOW)).toMatchObject({
      reason: 'invalid',
    });
    expect(parseRetryAfter('Sun, 20 Dec 0099 01:00:00 GMT', NOW)).toMatchObject({
      reason: 'invalid',
    });
  });
});

describe('MaintenanceModeVerifier compliant maintenance mode', () => {
  it('accepts a full maintenance response and discovers SEP and status links', async () => {
    const server = mockFetch((url) => {
      if (url.hostname === 'anchor.test' && url.pathname === '/.well-known/stellar.toml') {
        return new Response(WELL_KNOWN_TOML, {
          status: 200,
          headers: { 'content-type': 'text/plain' },
        });
      }
      if (url.hostname === 'status.anchor.test') return new Response('ok', { status: 200 });
      if (
        url.pathname === '/sep6/transactions' ||
        url.pathname === '/sep24/transactions' ||
        url.pathname === '/quote/prices'
      ) {
        return maintenanceResponse();
      }
      return new Response('missing', { status: 404 });
    });

    const verifier = new MaintenanceModeVerifier(server.fetchImpl, {
      domain: 'anchor.test',
      now: NOW,
      corsOrigin: 'https://wallet.example',
      origin: 'https://wallet.example',
      headers: { 'x-trace': 'audit-1' },
      timeoutMs: 1234,
    });
    const report = await verifier.verify();

    expect(report.ok).toBe(true);
    expect(report.findings).toEqual([]);
    expect(report.domain).toBe('anchor.test');
    expect(report.baseUrl).toBe('https://anchor.test/');
    expect(report.summary).toContain('Maintenance-mode compliance verified');
    expect(report.wellKnown).toMatchObject({
      url: 'https://anchor.test/.well-known/stellar.toml',
      ok: true,
      status: 200,
      maintenanceTable: true,
      findings: [],
    });
    expect(report.wellKnown.links).toEqual(
      expect.arrayContaining([
        'https://status.anchor.test/',
        'https://status.anchor.test/incidents',
        'https://status.anchor.test/rss',
        'https://status.anchor.test/nested',
      ]),
    );
    expect(report.endpoints.map((check) => check.url)).toEqual([
      'https://anchor.test/sep6/transactions',
      'https://anchor.test/sep24/transactions',
      'https://anchor.test/quote/prices',
    ]);
    for (const check of report.endpoints) {
      expect(check.ok).toBe(true);
      expect(check.status).toBe(503);
      expect(check.retryAfter).toMatchObject({
        valid: true,
        kind: 'delta-seconds',
        seconds: 120,
      });
      expect(check.cacheControl).toBe('no-store');
      expect(check.corsAllowOrigin).toBe('https://wallet.example');
      expect(check.maintenanceUntil).toBe('2026-12-20T02:00:00Z');
      expect(check.body).toEqual({
        error: 'Database upgrade in progress',
        maintenance_until: '2026-12-20T02:00:00Z',
      });
    }
    expect(report.statusPages).toHaveLength(4);
    expect(report.statusPages.every((page) => page.ok)).toBe(true);

    expect(server.calls).toHaveLength(8);
    const wellKnownCall = server.calls[0]!;
    expect(wellKnownCall.headers).toMatchObject({
      accept: 'text/plain',
      origin: 'https://wallet.example',
      'x-trace': 'audit-1',
    });
    const endpointCall = server.calls[1]!;
    expect(endpointCall.headers).toMatchObject({
      accept: 'application/json',
      origin: 'https://wallet.example',
      'x-trace': 'audit-1',
    });
  });

  it('accepts an IMF-fixdate Retry-After on explicit endpoints and preserves default headers', async () => {
    const server = mockFetch((url) => {
      if (url.pathname === '/.well-known/stellar.toml') {
        return new Response('# valid, empty TOML\n', { status: 200 });
      }
      if (url.pathname === '/custom/transactions') {
        return maintenanceResponse({
          'retry-after': FUTURE_DATE,
          'cache-control': 'private, no-store',
          'access-control-allow-origin': '*',
        });
      }
      if (url.pathname === '/explicit-status') return new Response('up', { status: 200 });
      return new Response('missing', { status: 404 });
    });

    const report = await auditMaintenance(
      'https://anchor.test/should-be-ignored?x=1',
      server.fetchImpl,
      {
        endpoints: ['/custom/transactions', 'https://anchor.test/custom/transactions'],
        statusPageUrl: '/explicit-status',
        now: NOW,
      },
    );

    expect(report.ok).toBe(true);
    expect(report.baseUrl).toBe('https://anchor.test/');
    expect(report.endpoints).toHaveLength(1);
    expect(report.endpoints[0]?.retryAfter).toMatchObject({
      valid: true,
      kind: 'http-date',
      date: FUTURE_DATE,
    });
    expect(report.statusPages.map((page) => page.url)).toEqual([
      'https://anchor.test/explicit-status',
    ]);
    expect(server.calls[0]?.headers).toEqual({
      accept: 'text/plain',
      origin: 'https://stellar.org',
    });
  });

  it('falls back to /transactions when no service endpoints are declared', async () => {
    const server = mockFetch((url) => {
      if (url.pathname === '/.well-known/stellar.toml')
        return new Response('# empty', { status: 200 });
      if (url.pathname === '/transactions')
        return maintenanceResponse({ 'access-control-allow-origin': '*' });
      return new Response('missing', { status: 404 });
    });
    const report = await auditMaintenance('anchor.test', server.fetchImpl, {
      endpoints: [],
      now: NOW,
    });
    expect(report.ok).toBe(true);
    expect(report.endpoints.map((check) => check.url)).toEqual([
      'https://anchor.test/transactions',
    ]);
  });

  it('warns on unparseable stellar.toml without failing the well-known availability check', async () => {
    const server = mockFetch((url) => {
      if (url.pathname === '/.well-known/stellar.toml') {
        return new Response('not = [valid toml', { status: 200 });
      }
      if (url.pathname === '/transactions') return maintenanceResponse();
      return new Response('missing', { status: 404 });
    });
    const report = await auditMaintenance('anchor.test', server.fetchImpl, { now: NOW });

    expect(report.ok).toBe(true);
    expect(report.wellKnown.ok).toBe(true);
    expect(report.wellKnown.maintenanceTable).toBe(false);
    expect(report.findings).toHaveLength(1);
    expect(report.findings[0]).toMatchObject({
      code: 'maintenance/well-known-invalid-toml',
      severity: 'warning',
    });
    expect(renderMaintenanceReport(report)).toContain('Result: pass');
  });

  it('handles every TOML service-discovery branch and lowercase maintenance tables', async () => {
    const toml = `TRANSFER_SERVER = "https://anchor.test/sep6/transactions"
TRANSFER_SERVER_SEP0024 = "https://anchor.test/sep6"
DIRECT_PAYMENT_SERVER = 42
ANCHOR_QUOTE_SERVER = "https://anchor.test/quote?token=1#frag"
WEB_AUTH_ENDPOINT = "https://anchor.test/auth"
KYC_SERVER = "ftp://anchor.test/kyc"
[maintenance]
links = ["https://status.anchor.test"]
`;
    const server = mockFetch((url) => {
      if (url.pathname === '/.well-known/stellar.toml') return new Response(toml, { status: 200 });
      if (url.hostname === 'status.anchor.test') return new Response('ok', { status: 200 });
      return maintenanceResponse({ 'access-control-allow-origin': '*' });
    });
    const report = await auditMaintenance('anchor.test', server.fetchImpl);
    expect(report.ok).toBe(true);
    expect(report.endpoints.map((check) => check.url)).toEqual([
      'https://anchor.test/sep6/transactions',
      'https://anchor.test/quote/prices',
      'https://anchor.test/auth',
    ]);
    expect(report.wellKnown.maintenanceTable).toBe(true);
  });
});

describe('MaintenanceModeVerifier defect detection', () => {
  async function auditEndpoint(
    buildResponse: () => Response,
    options: { corsOrigin?: string } = {},
  ): Promise<{
    report: MaintenanceAuditReport;
    endpoint: MaintenanceAuditReport['endpoints'][number] | undefined;
  }> {
    const server = mockFetch((url) => {
      if (url.pathname === '/.well-known/stellar.toml')
        return new Response('# ok', { status: 200 });
      if (url.pathname === '/transactions') return buildResponse();
      return new Response('missing', { status: 404 });
    });
    const report = await auditMaintenance('anchor.test', server.fetchImpl, {
      endpoints: ['https://anchor.test/transactions'],
      now: NOW,
      ...options,
    });
    return { report, endpoint: report.endpoints[0] };
  }

  it('treats a blank Retry-After header as missing', async () => {
    const { report, endpoint } = await auditEndpoint(
      () =>
        new Response('', {
          status: 503,
          headers: { 'retry-after': '   ' },
        }),
    );
    expect(report.ok).toBe(false);
    expect(endpoint?.status).toBe(503);
    expect(report.findings.map((finding) => finding.code)).toContain(
      'maintenance/missing-retry-after',
    );
  });

  it('flags Retry-After: 0 and responses missing no-store and CORS', async () => {
    const body = new Response(COMPLIANT_BODY, {
      status: 503,
      headers: {
        'content-type': 'application/json',
        'retry-after': '0',
        'cache-control': 'public, max-age=60',
        'access-control-allow-origin': '   ',
      },
    });
    const { report, endpoint } = await auditEndpoint(() => body);
    expect(report.ok).toBe(false);
    expect(endpoint?.retryAfter).toMatchObject({ valid: false, reason: 'zero' });
    expect(endpoint?.cacheControl).toBe('public, max-age=60');
    expect(endpoint?.corsAllowOrigin).toBe('');
    const codes = report.findings.map((finding) => finding.code);
    expect(codes).toEqual(
      expect.arrayContaining([
        'maintenance/retry-after-zero',
        'maintenance/missing-no-store',
        'maintenance/missing-cors',
      ]),
    );
    expect(
      report.findings.find((finding) => finding.code === 'maintenance/retry-after-zero')?.value,
    ).toBe('0');
    expect(
      report.findings.find((finding) => finding.code === 'maintenance/missing-no-store')?.message,
    ).toContain('does not include no-store');
  });

  it('flags missing maintenance headers and an empty body together', async () => {
    const { report, endpoint } = await auditEndpoint(() => new Response(null, { status: 503 }));
    expect(report.ok).toBe(false);
    expect(endpoint?.cacheControl).toBeUndefined();
    expect(endpoint?.corsAllowOrigin).toBeUndefined();
    const codes = report.findings.map((finding) => finding.code);
    expect(codes).toEqual(
      expect.arrayContaining([
        'maintenance/missing-retry-after',
        'maintenance/missing-no-store',
        'maintenance/missing-cors',
        'maintenance/invalid-json',
      ]),
    );
    expect(
      report.findings.find((finding) => finding.code === 'maintenance/missing-no-store')?.message,
    ).toContain('is missing Cache-Control: no-store');
  });

  it('flags past HTTP-date Retry-After and CORS origin mismatch', async () => {
    const { report } = await auditEndpoint(
      () =>
        maintenanceResponse({
          'retry-after': PAST_DATE,
          'access-control-allow-origin': 'https://evil.example',
        }),
      { corsOrigin: 'https://wallet.example' },
    );
    expect(report.ok).toBe(false);
    expect(
      report.findings.find((finding) => finding.code === 'maintenance/retry-after-past')?.value,
    ).toBe(PAST_DATE);
    const mismatch = report.findings.find(
      (finding) => finding.code === 'maintenance/cors-mismatch',
    );
    expect(mismatch?.value).toBe('https://evil.example');
    expect(mismatch?.message).toContain('expected "https://wallet.example"');
  });

  it('flags invalid Retry-After values', async () => {
    const { report, endpoint } = await auditEndpoint(() =>
      maintenanceResponse({ 'retry-after': 'tomorrow' }),
    );
    expect(endpoint?.retryAfter).toMatchObject({ valid: false, reason: 'invalid' });
    expect(
      report.findings.some((finding) => finding.code === 'maintenance/invalid-retry-after'),
    ).toBe(true);
  });

  it('detects raw HTML 502 pages with and without a text/html content type', async () => {
    const flagged = await auditEndpoint(
      () =>
        new Response('<!DOCTYPE html><html><body>502 Bad Gateway</body></html>', {
          status: 502,
          headers: { 'content-type': 'text/html' },
        }),
    );
    expect(flagged.report.ok).toBe(false);
    expect(flagged.endpoint?.status).toBe(502);
    expect(flagged.endpoint?.retryAfter).toBeUndefined();
    expect(flagged.report.findings[0]).toMatchObject({
      code: 'maintenance/html-error-page',
      severity: 'error',
    });
    expect(flagged.report.findings[0]?.message).toContain('received an HTML error page (HTTP 502)');

    const raw = await auditEndpoint(
      () => new Response('<!doctype html><title>Nginx 502</title>', { status: 502 }),
    );
    expect(raw.report.findings[0]?.code).toBe('maintenance/html-error-page');

    const htmlTag = await auditEndpoint(
      () =>
        new Response('<html><body>Maintenance</body></html>', {
          status: 503,
          headers: {
            'content-type': 'text/plain',
            'retry-after': '120',
            'cache-control': 'no-store',
            'access-control-allow-origin': '*',
          },
        }),
    );
    expect(htmlTag.report.findings.map((finding) => finding.code)).toContain(
      'maintenance/html-error-page',
    );
  });

  it('flags non-503 responses with JSON bodies as unexpected status', async () => {
    const { report, endpoint } = await auditEndpoint(() =>
      jsonResponse({ error: 'down' }, 500, {
        'cache-control': 'no-cache',
        'access-control-allow-origin': '*',
      }),
    );
    expect(report.ok).toBe(false);
    expect(endpoint?.status).toBe(500);
    expect(endpoint?.cacheControl).toBe('no-cache');
    expect(endpoint?.corsAllowOrigin).toBe('*');
    expect(report.findings[0]?.code).toBe('maintenance/unexpected-status');
  });

  it('flags malformed JSON bodies and non-object JSON payloads', async () => {
    const malformed = await auditEndpoint(
      () =>
        new Response('not json at all', {
          status: 503,
          headers: {
            'retry-after': '120',
            'cache-control': 'no-store',
            'access-control-allow-origin': '*',
          },
        }),
    );
    expect(malformed.report.findings.map((finding) => finding.code)).toContain(
      'maintenance/invalid-json',
    );
    expect(
      malformed.report.findings.find((finding) => finding.code === 'maintenance/invalid-json')
        ?.message,
    ).toContain('not valid JSON');

    const array = await auditEndpoint(
      () =>
        new Response('[]', {
          status: 503,
          headers: {
            'retry-after': '120',
            'cache-control': 'no-store',
            'access-control-allow-origin': '*',
          },
        }),
    );
    const arrayFinding = array.report.findings.find(
      (finding) => finding.code === 'maintenance/invalid-body',
    );
    expect(arrayFinding?.field).toBe('body');
  });

  it('validates error and maintenance_until fields in the JSON body', async () => {
    const validHeaders = {
      'retry-after': '120',
      'cache-control': 'no-store',
      'access-control-allow-origin': '*',
    };
    const missingFields = await auditEndpoint(
      () => new Response(JSON.stringify({}), { status: 503, headers: validHeaders }),
    );
    expect(
      missingFields.report.findings
        .filter((finding) => finding.code === 'maintenance/invalid-body')
        .map((finding) => finding.field),
    ).toEqual(['error', 'maintenance_until']);

    const blanks = await auditEndpoint(
      () =>
        new Response(JSON.stringify({ error: '', maintenance_until: '   ' }), {
          status: 503,
          headers: validHeaders,
        }),
    );
    expect(
      blanks.report.findings.filter((finding) => finding.code === 'maintenance/invalid-body'),
    ).toHaveLength(2);

    const badDate = await auditEndpoint(
      () =>
        new Response(JSON.stringify({ error: 'down', maintenance_until: 'soon' }), {
          status: 503,
          headers: validHeaders,
        }),
    );
    const badDateFinding = badDate.report.findings.find(
      (finding) => finding.code === 'maintenance/invalid-body',
    );
    expect(badDateFinding?.field).toBe('maintenance_until');
    expect(badDateFinding?.message).toContain('not a valid timestamp');
  });
});

describe('MaintenanceModeVerifier availability and input errors', () => {
  it('reports unreachable endpoints and well-known outages', async () => {
    const endpointFailure = mockFetch((url) => {
      if (url.pathname === '/.well-known/stellar.toml')
        return new Response('# ok', { status: 200 });
      throw new Error('connection refused');
    });
    const endpointReport = await auditMaintenance('anchor.test', endpointFailure.fetchImpl, {
      endpoints: ['https://anchor.test/transactions'],
      now: NOW,
    });
    expect(endpointReport.ok).toBe(false);
    expect(endpointReport.endpoints[0]?.ok).toBe(false);
    expect(endpointReport.findings[0]).toMatchObject({
      code: 'maintenance/unreachable',
      severity: 'error',
    });
    expect(renderMaintenanceReport(endpointReport)).toContain('unreachable');

    const wellKnownFailure = mockFetch((url) => {
      if (url.pathname === '/.well-known/stellar.toml') throw new Error('offline');
      return maintenanceResponse();
    });
    const failureReport = await auditMaintenance('anchor.test', wellKnownFailure.fetchImpl, {
      endpoints: ['https://anchor.test/transactions'],
      now: NOW,
    });
    expect(failureReport.ok).toBe(false);
    expect(
      failureReport.findings.some(
        (finding) =>
          finding.code === 'maintenance/unreachable' && finding.endpoint?.includes('stellar.toml'),
      ),
    ).toBe(true);

    const unavailable = mockFetch((url) => {
      if (url.pathname === '/.well-known/stellar.toml')
        return new Response('down', { status: 503 });
      return maintenanceResponse();
    });
    const unavailableReport = await auditMaintenance('anchor.test', unavailable.fetchImpl, {
      endpoints: ['https://anchor.test/transactions'],
      now: NOW,
    });
    expect(unavailableReport.ok).toBe(false);
    expect(unavailableReport.wellKnown.ok).toBe(false);
    expect(unavailableReport.wellKnown.status).toBe(503);
    expect(unavailableReport.findings[0]).toMatchObject({
      code: 'maintenance/well-known-unavailable',
      status: 503,
    });
  });

  it('checks optional status pages and reports unreachable, failing, or invalid links', async () => {
    const server = mockFetch((url) => {
      if (url.pathname === '/.well-known/stellar.toml')
        return new Response('# ok', { status: 200 });
      if (url.pathname === '/transactions') return maintenanceResponse();
      if (url.pathname === '/status-ok') return new Response('up', { status: 200 });
      if (url.pathname === '/status-404') return new Response('gone', { status: 404 });
      if (url.pathname === '/status-throws') throw new Error('status page offline');
      return new Response('missing', { status: 404 });
    });
    const report = await auditMaintenance('anchor.test', server.fetchImpl, {
      endpoints: ['https://anchor.test/transactions'],
      statusPageUrl: 'ftp://status.anchor.test',
      now: NOW,
    });
    expect(report.ok).toBe(false);
    expect(report.statusPages).toHaveLength(1);
    expect(report.statusPages[0]?.ok).toBe(false);
    expect(report.findings[0]?.code).toBe('maintenance/invalid-url');

    const partial = await auditMaintenance('anchor.test', server.fetchImpl, {
      endpoints: ['https://anchor.test/transactions'],
      now: NOW,
      statusPageUrl: '/status-ok',
    });
    expect(partial.ok).toBe(true);
    expect(partial.statusPages[0]).toMatchObject({
      url: 'https://anchor.test/status-ok',
      status: 200,
      ok: true,
    });

    const viaOptionsEndpoint = await auditMaintenance('anchor.test', server.fetchImpl, {
      endpoints: ['https://anchor.test/transactions'],
      now: NOW,
      statusPageUrl: '/status-404',
    });
    expect(viaOptionsEndpoint.statusPages[0]).toMatchObject({ status: 404, ok: false });
    expect(viaOptionsEndpoint.findings[0]?.message).toContain('returned HTTP 404');

    const thrown = await auditMaintenance('anchor.test', server.fetchImpl, {
      endpoints: ['https://anchor.test/transactions'],
      now: NOW,
      statusPageUrl: '/status-throws',
    });
    expect(thrown.statusPages[0]?.ok).toBe(false);
    expect(thrown.statusPages[0]?.status).toBeUndefined();
    expect(thrown.findings[0]?.message).toContain('could not be reached');
    expect(renderMaintenanceReport(thrown)).toContain('unreachable');
  });

  it('reports invalid endpoints and status-page URLs', async () => {
    const server = mockFetch((url) => {
      if (url.pathname === '/.well-known/stellar.toml')
        return new Response('# ok', { status: 200 });
      return maintenanceResponse();
    });
    const report = await auditMaintenance('anchor.test', server.fetchImpl, {
      endpoints: ['ftp://anchor.test/transactions', 'http://[invalid'],
      statusPageUrl: 'ftp://status.anchor.test',
      now: NOW,
    });
    expect(report.ok).toBe(false);
    expect(report.endpoints).toEqual([]);
    expect(
      report.findings.filter((finding) => finding.code === 'maintenance/invalid-url'),
    ).toHaveLength(3);
    expect(server.calls).toHaveLength(1);
  });

  it('rejects empty and non-HTTP domains without fetching', async () => {
    let called = false;
    const fetchImpl = (async () => {
      called = true;
      return new Response('{}');
    }) as unknown as typeof fetch;

    const empty = await new MaintenanceModeVerifier(fetchImpl).verify();
    expect(empty.ok).toBe(false);
    expect(empty.findings[0]?.code).toBe('maintenance/invalid-domain');
    expect(empty.baseUrl).toBe('');
    expect(empty.wellKnown).toMatchObject({ url: '', ok: false, links: [] });

    const invalid = await auditMaintenance('ftp://anchor.test', fetchImpl);
    expect(invalid.findings[0]?.code).toBe('maintenance/invalid-domain');

    const malformed = await auditMaintenance('http://[', fetchImpl);
    expect(malformed.findings[0]?.code).toBe('maintenance/invalid-domain');
    expect(called).toBe(false);
  });
});

describe('renderMaintenanceReport', () => {
  it('renders passing and invalid-domain reports, maintenance tables, and invalid Retry-After', () => {
    const synthetic: MaintenanceAuditReport = {
      ok: false,
      domain: '',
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
      findings: [
        {
          code: 'maintenance/invalid-domain',
          severity: 'error',
          message: 'bad domain',
        },
      ],
      summary: 'failed',
    };
    const invalidText = renderMaintenanceReport(synthetic);
    expect(invalidText).toContain('Maintenance-mode audit — (invalid domain)');
    expect(invalidText).toContain('well-known: (not checked) -> unavailable');
    expect(invalidText).toContain('[error] maintenance/invalid-domain: bad domain');
    expect(invalidText).toContain('Result: fail');

    const passReport: MaintenanceAuditReport = {
      ok: true,
      domain: 'anchor.test',
      baseUrl: 'https://anchor.test/',
      wellKnown: {
        url: 'https://anchor.test/.well-known/stellar.toml',
        ok: true,
        status: 200,
        maintenanceTable: true,
        links: ['https://status.anchor.test'],
        findings: [],
      },
      endpoints: [
        {
          url: 'https://anchor.test/transactions',
          ok: false,
          status: 503,
          retryAfter: {
            present: true,
            valid: false,
            reason: 'zero',
            message: 'zero',
          },
          findings: [],
        },
      ],
      statusPages: [
        {
          url: 'https://status.anchor.test',
          ok: true,
          status: 200,
          findings: [],
        },
      ],
      findings: [],
      summary: 'ok',
    };
    const passText = renderMaintenanceReport(passReport);
    expect(passText).toContain('stellar.toml declares a [MAINTENANCE] table.');
    expect(passText).toContain('endpoint https://anchor.test/transactions: HTTP 503 (fail)');
    expect(passText).toContain('retry-after: invalid');
    expect(passText).toContain('status pages: https://status.anchor.test (200)');
    expect(passText).toContain('No maintenance-mode issues found.');
    expect(passText).toContain('Result: pass');
  });
});

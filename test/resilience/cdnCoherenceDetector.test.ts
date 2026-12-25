import { afterEach, describe, expect, it, vi } from 'vitest';
import { createServer } from 'node:http';
import type { AddressInfo } from 'node:net';
import {
  CdnCacheCoherenceDetector,
  assertProbeUrl,
  effectiveTtl,
  fetchWithHost,
  identifyCdn,
  parseCacheControl,
  renderCdnReport,
  type CdnProbeResult,
} from '../../src/resilience/cdnCoherenceDetector.js';

const BODY_A = 'VERSION = "2.0.0"\nSIGNING_KEY = "GAAA"\n';
const BODY_B = 'VERSION = "2.0.0"\nSIGNING_KEY = "GBBB"\n';

interface FakeEdge {
  body?: string;
  status?: number;
  headers?: Record<string, string>;
  /** Status for the conditional request; defaults to 304 when validators exist. */
  conditional?: number;
  throws?: string;
}

/** A fetch that answers per URL and records every request, so no test touches the network. */
function fakeFetch(edges: Record<string, FakeEdge>) {
  const calls: { url: string; headers: Record<string, string>; redirect?: string }[] = [];
  let inFlight = 0;
  let maxInFlight = 0;
  const impl = (async (input: URL | string, init?: RequestInit) => {
    const url = String(input);
    const headers = Object.fromEntries(
      Object.entries((init?.headers ?? {}) as Record<string, string>),
    );
    calls.push({ url, headers, redirect: init?.redirect });
    inFlight++;
    maxInFlight = Math.max(maxInFlight, inFlight);
    try {
      await new Promise((r) => setTimeout(r, 5));
      const edge = edges[url];
      if (edge === undefined) return new Response('not found', { status: 404 });
      if (edge.throws !== undefined) throw new Error(edge.throws);
      const conditional = 'If-None-Match' in headers || 'If-Modified-Since' in headers;
      if (conditional) {
        const status = edge.conditional ?? 304;
        return new Response(status === 304 ? null : (edge.body ?? BODY_A), { status });
      }
      const status = edge.status ?? 200;
      return new Response(status >= 300 && status < 400 ? null : (edge.body ?? BODY_A), {
        status,
        headers: edge.headers ?? {},
      });
    } finally {
      inFlight--;
    }
  }) as unknown as typeof fetch;
  return { impl, calls, maxInFlight: () => maxInFlight };
}

const GOOD = {
  'cache-control': 'public, max-age=300',
  etag: '"v1"',
  'last-modified': 'Wed, 16 Dec 2026 10:00:00 GMT',
};
const url = (host: string) => `https://${host}/.well-known/stellar.toml`;
const t = (name: string, host = name) => ({ name, url: url(host) });
const ids = (r: { findings: { id: string }[] }) => r.findings.map((f) => f.id);

describe('Cache-Control parsing', () => {
  it('reads max-age, s-maxage and stale-while-revalidate', () => {
    expect(
      parseCacheControl('public, max-age=600, s-maxage=60, stale-while-revalidate=30'),
    ).toEqual({
      maxAge: 600,
      sMaxAge: 60,
      staleWhileRevalidate: 30,
      noStore: false,
      noCache: false,
      isPrivate: false,
    });
  });

  it('reads the flag directives case-insensitively', () => {
    expect(parseCacheControl('No-Store, NO-CACHE, Private')).toMatchObject({
      noStore: true,
      noCache: true,
      isPrivate: true,
    });
  });

  it('ignores a malformed number, an unknown directive and a missing header', () => {
    expect(
      parseCacheControl(
        'max-age=abc, s-maxage=-5, max-age=1.5, immutable, stale-while-revalidate="9"',
      ),
    ).toEqual({
      staleWhileRevalidate: 9,
      noStore: false,
      noCache: false,
      isPrivate: false,
    });
    expect(parseCacheControl(null)).toEqual({ noStore: false, noCache: false, isPrivate: false });
    expect(parseCacheControl(undefined).maxAge).toBeUndefined();
  });

  it('computes how long a shared cache may serve the file', () => {
    expect(effectiveTtl(parseCacheControl('max-age=300'))).toBe(300);
    expect(effectiveTtl(parseCacheControl('max-age=300, s-maxage=60'))).toBe(60);
    expect(effectiveTtl(parseCacheControl('max-age=300, stale-while-revalidate=100'))).toBe(400);
    expect(effectiveTtl(parseCacheControl('max-age=300, no-store'))).toBe(0);
    expect(effectiveTtl(parseCacheControl('max-age=300, no-cache'))).toBe(0);
    expect(effectiveTtl(parseCacheControl('max-age=300, private'))).toBe(0);
    expect(effectiveTtl(parseCacheControl(''))).toBe(0);
  });
});

describe('CDN identification', () => {
  const h = (init: Record<string, string>) => new Headers(init);
  it('names each CDN from its diagnostic headers', () => {
    expect(identifyCdn(h({ 'cf-cache-status': 'HIT' }))).toBe('Cloudflare');
    expect(identifyCdn(h({ 'cf-ray': 'abc' }))).toBe('Cloudflare');
    expect(identifyCdn(h({ 'x-cache': 'Hit from cloudfront' }))).toBe('CloudFront');
    expect(identifyCdn(h({ via: '1.1 abc.cloudfront.net (CloudFront)' }))).toBe('CloudFront');
    expect(identifyCdn(h({ 'x-amz-cf-id': 'x' }))).toBe('CloudFront');
    expect(identifyCdn(h({ 'x-served-by': 'cache-fra123' }))).toBe('Fastly');
    expect(identifyCdn(h({ server: 'Fastly' }))).toBe('Fastly');
    expect(identifyCdn(h({ 'x-fastly-request-id': '1' }))).toBe('Fastly');
    expect(identifyCdn(h({ server: 'AkamaiGHost' }))).toBe('Akamai');
    expect(identifyCdn(h({ 'x-akamai-request-id': '1' }))).toBe('Akamai');
    expect(identifyCdn(h({ server: 'nginx' }))).toBeUndefined();
  });
});

describe('probe URL safety', () => {
  it('accepts https and loopback http', () => {
    expect(assertProbeUrl('https://example.org/x').hostname).toBe('example.org');
    expect(assertProbeUrl('http://127.0.0.1:8080/x').port).toBe('8080');
    expect(assertProbeUrl('http://localhost/x').hostname).toBe('localhost');
  });

  it('rejects other http, other schemes, credentials and garbage', () => {
    expect(() => assertProbeUrl('http://example.org/x')).toThrow(/must use https/);
    expect(() => assertProbeUrl('ftp://example.org/x')).toThrow(/must use https/);
    expect(() => assertProbeUrl('https://user:pw@example.org/x')).toThrow(/credentials/);
    expect(() => assertProbeUrl('https://user@example.org/x')).toThrow(/credentials/);
    expect(() => assertProbeUrl('not a url')).toThrow(/not a valid URL/);
  });
});

describe('coherent endpoints', () => {
  it('reports one digest, no findings, and sends manual-redirect GETs', async () => {
    const fake = fakeFetch({
      [url('a.example')]: { headers: GOOD },
      [url('b.example')]: { headers: GOOD },
    });
    const report = await new CdnCacheCoherenceDetector({ fetch: fake.impl }).audit('example.org', [
      t('public', 'a.example'),
      t('edge', 'b.example'),
    ]);
    expect(report.coherent).toBe(true);
    expect(report.digests).toHaveLength(1);
    expect(report.digests[0]!.targets).toEqual(['public', 'edge']);
    expect(report.findings).toEqual([]);
    expect(report.ok).toBe(true);
    expect(report.probes[0]).toMatchObject({
      ok: true,
      status: 200,
      etag: '"v1"',
      bytes: BODY_A.length,
    });
    expect(report.probes[0]!.sha256).toMatch(/^[0-9a-f]{64}$/);
    expect(fake.calls.every((c) => c.redirect === 'manual')).toBe(true);
  });

  it('checks conditional requests with If-None-Match, then If-Modified-Since', async () => {
    const fake = fakeFetch({
      [url('etag.example')]: { headers: { 'cache-control': 'max-age=60', etag: '"x"' } },
      [url('date.example')]: {
        headers: {
          'cache-control': 'max-age=60',
          'last-modified': 'Wed, 16 Dec 2026 10:00:00 GMT',
        },
      },
    });
    const report = await new CdnCacheCoherenceDetector({ fetch: fake.impl }).audit('d', [
      t('etag', 'etag.example'),
      t('date', 'date.example'),
    ]);
    expect(report.probes.map((p) => p.conditional)).toEqual([
      { status: 304, supported: true },
      { status: 304, supported: true },
    ]);
    expect(fake.calls.some((c) => c.headers['If-None-Match'] === '"x"')).toBe(true);
    expect(fake.calls.some((c) => 'If-Modified-Since' in c.headers)).toBe(true);
  });

  it('sends the Host header to an edge reached by address', async () => {
    const fake = fakeFetch({ 'https://203.0.113.9/.well-known/stellar.toml': { headers: GOOD } });
    await new CdnCacheCoherenceDetector({ fetch: fake.impl }).probe({
      name: 'edge',
      url: 'https://203.0.113.9/.well-known/stellar.toml',
      hostHeader: 'anchor.example',
    });
    expect(fake.calls[0]!.headers.Host).toBe('anchor.example');
  });
});

describe('split-brain edges', () => {
  it('flags different content and names the edge with the older Last-Modified as stale', async () => {
    const fake = fakeFetch({
      [url('fresh.example')]: {
        body: BODY_B,
        headers: { ...GOOD, 'last-modified': 'Wed, 16 Dec 2026 12:00:00 GMT', etag: '"v2"' },
      },
      [url('stale.example')]: { body: BODY_A, headers: GOOD },
      [url('stale2.example')]: { body: BODY_A, headers: GOOD },
    });
    const report = await new CdnCacheCoherenceDetector({ fetch: fake.impl }).audit('d', [
      t('public', 'fresh.example'),
      t('pop-1', 'stale.example'),
      t('pop-2', 'stale2.example'),
    ]);
    expect(report.coherent).toBe(false);
    expect(report.ok).toBe(false);
    expect(report.digests.map((d) => d.targets)).toEqual([['public'], ['pop-1', 'pop-2']]);
    const split = report.findings.find((f) => f.id === 'split-brain')!;
    expect(split.severity).toBe('error');
    expect(split.message).toContain('Stale: pop-1, pop-2');
    expect(split.targets).toEqual(['public', 'pop-1', 'pop-2']);
  });

  it('still flags split brain when no Last-Modified says which side is stale', async () => {
    const fake = fakeFetch({
      [url('a.example')]: { body: BODY_A, headers: { 'cache-control': 'max-age=60', etag: '"1"' } },
      [url('b.example')]: { body: BODY_B, headers: { 'cache-control': 'max-age=60', etag: '"2"' } },
    });
    const report = await new CdnCacheCoherenceDetector({ fetch: fake.impl }).audit('d', [
      t('a', 'a.example'),
      t('b', 'b.example'),
    ]);
    const split = report.findings.find((f) => f.id === 'split-brain')!;
    expect(split.message).not.toContain('Stale:');
    expect(split.message).toContain(' vs ');
  });

  it('does not guess staleness when only some edges send Last-Modified', async () => {
    const fake = fakeFetch({
      [url('a.example')]: { body: BODY_A, headers: GOOD },
      [url('b.example')]: { body: BODY_B, headers: { 'cache-control': 'max-age=60', etag: '"2"' } },
    });
    const report = await new CdnCacheCoherenceDetector({ fetch: fake.impl }).audit('d', [
      t('a', 'a.example'),
      t('b', 'b.example'),
    ]);
    expect(report.findings.find((f) => f.id === 'split-brain')!.message).not.toContain('Stale:');
  });

  it('notes ETags that differ over identical content', async () => {
    const fake = fakeFetch({
      [url('a.example')]: { headers: { ...GOOD, etag: '"a"' } },
      [url('b.example')]: { headers: { ...GOOD, etag: '"b"' } },
    });
    const report = await new CdnCacheCoherenceDetector({ fetch: fake.impl }).audit('d', [
      t('a', 'a.example'),
      t('b', 'b.example'),
    ]);
    expect(report.coherent).toBe(true);
    expect(report.findings.find((f) => f.id === 'etag-mismatch')).toMatchObject({
      severity: 'info',
    });
  });
});

describe('cache header hygiene', () => {
  const one = async (edge: FakeEdge) => {
    const fake = fakeFetch({ [url('x.example')]: edge });
    return new CdnCacheCoherenceDetector({ fetch: fake.impl }).audit('d', [
      t('public', 'x.example'),
    ]);
  };

  it('warns about a TTL above an hour, naming each component', async () => {
    const report = await one({
      headers: { ...GOOD, 'cache-control': 'max-age=86400, stale-while-revalidate=600' },
    });
    const f = report.findings.find((x) => x.id === 'ttl-too-long')!;
    expect(f.severity).toBe('warning');
    expect(f.message).toContain('up to 87000s');
    expect(f.message).toContain('max-age 86400');
    expect(f.message).toContain('stale-while-revalidate 600');
    expect(f.message).toContain('at or below 3600s');
  });

  it('accepts exactly one hour, and honours a custom limit', async () => {
    expect(ids(await one({ headers: { ...GOOD, 'cache-control': 'max-age=3600' } }))).not.toContain(
      'ttl-too-long',
    );
    const fake = fakeFetch({
      [url('x.example')]: { headers: { ...GOOD, 'cache-control': 'max-age=120' } },
    });
    const strict = new CdnCacheCoherenceDetector({ fetch: fake.impl, maxTtlSeconds: 60 });
    expect(ids(await strict.audit('d', [t('p', 'x.example')]))).toContain('ttl-too-long');
  });

  it('prefers s-maxage for the shared-cache TTL', async () => {
    const report = await one({
      headers: { ...GOOD, 'cache-control': 'max-age=86400, s-maxage=60' },
    });
    expect(ids(report)).not.toContain('ttl-too-long');
  });

  it('notes a missing Cache-Control header, but not no-store', async () => {
    expect(ids(await one({ headers: { etag: '"v"' } }))).toContain('no-cache-control');
    expect(ids(await one({ headers: { etag: '"v"', 'cache-control': 'no-store' } }))).not.toContain(
      'no-cache-control',
    );
    expect(ids(await one({ headers: { etag: '"v"', 'cache-control': 'private' } }))).not.toContain(
      'no-cache-control',
    );
  });

  it('warns when there are no validators, and when conditional requests are ignored', async () => {
    const none = await one({ headers: { 'cache-control': 'max-age=60' } });
    expect(ids(none)).toContain('no-validators');
    expect(none.probes[0]!.conditional).toBeUndefined();
    const ignored = await one({ headers: GOOD, conditional: 200 });
    const f = ignored.findings.find((x) => x.id === 'no-conditional')!;
    expect(f.message).toContain('returned 200 instead of 304');
    expect(ids(ignored)).not.toContain('no-validators');
  });

  it('reports a cache serving a stale copy', async () => {
    const report = await one({ headers: { ...GOOD, 'cf-cache-status': 'STALE', age: '7200' } });
    expect(report.probes[0]).toMatchObject({ cacheStatus: 'STALE', age: 7200, cdn: 'Cloudflare' });
    expect(report.findings.find((f) => f.id === 'serving-stale')!.message).toContain('age 7200s');
    const noAge = await one({ headers: { ...GOOD, 'x-cache': 'Expired from cloudfront' } });
    expect(noAge.findings.find((f) => f.id === 'serving-stale')!.message).not.toContain('age');
    expect(ids(await one({ headers: { ...GOOD, 'cf-cache-status': 'HIT' } }))).not.toContain(
      'serving-stale',
    );
  });

  it('names which TTL components are missing when only s-maxage is set', async () => {
    const f = (await one({ headers: { ...GOOD, 'cache-control': 's-maxage=7200' } })).findings.find(
      (x) => x.id === 'ttl-too-long',
    )!;
    expect(f.message).toContain('max-age -');
    expect(f.message).toContain('s-maxage 7200');
    expect(f.message).toContain('stale-while-revalidate -');
  });

  it('reads an empty X-Cache header as no cache status', async () => {
    expect(
      (await one({ headers: { ...GOOD, 'x-cache': '' } })).probes[0]!.cacheStatus,
    ).toBeUndefined();
    expect(
      (await one({ headers: { ...GOOD, 'x-cache': 'Hit from cloudfront' } })).probes[0]!
        .cacheStatus,
    ).toBe('HIT');
  });

  it('ignores a bad Age header', async () => {
    expect((await one({ headers: { ...GOOD, age: 'soon' } })).probes[0]!.age).toBeUndefined();
    expect((await one({ headers: { ...GOOD, age: '-3' } })).probes[0]!.age).toBeUndefined();
  });
});

describe('CORS cached without Vary: Origin', () => {
  const one = async (headers: Record<string, string>) => {
    const fake = fakeFetch({ [url('x.example')]: { headers: { ...GOOD, ...headers } } });
    return new CdnCacheCoherenceDetector({ fetch: fake.impl }).audit('d', [
      t('public', 'x.example'),
    ]);
  };

  it('is an error when a per-request origin is cacheable without Vary: Origin', async () => {
    const report = await one({ 'access-control-allow-origin': 'https://wallet.example' });
    const f = report.findings.find((x) => x.id === 'cors-missing-vary')!;
    expect(f.severity).toBe('error');
    expect(f.message).toContain('https://wallet.example');
    expect(report.ok).toBe(false);
    expect(report.probes[0]!.allowOrigin).toBe('https://wallet.example');
  });

  it('is fine with Vary: Origin, a Vary list containing it, or Vary: *', async () => {
    for (const vary of ['Origin', 'Accept-Encoding, Origin', 'accept-encoding,  ORIGIN', '*']) {
      expect(
        ids(await one({ 'access-control-allow-origin': 'https://w.example', vary })),
      ).not.toContain('cors-missing-vary');
    }
  });

  it('is fine for the static wildcard, and for responses that are not cacheable', async () => {
    expect(ids(await one({ 'access-control-allow-origin': '*' }))).not.toContain(
      'cors-missing-vary',
    );
    expect(
      ids(
        await one({
          'access-control-allow-origin': 'https://w.example',
          'cache-control': 'no-store',
        }),
      ),
    ).not.toContain('cors-missing-vary');
    expect(ids(await one({ vary: 'Accept-Encoding' }))).not.toContain('cors-missing-vary');
  });

  it('is an error when Vary lists other headers only', async () => {
    expect(
      ids(
        await one({ 'access-control-allow-origin': 'https://w.example', vary: 'Accept-Encoding' }),
      ),
    ).toContain('cors-missing-vary');
  });
});

describe('failures and limits', () => {
  it('reports a probe that failed and compares the rest', async () => {
    const fake = fakeFetch({
      [url('a.example')]: { headers: GOOD },
      [url('b.example')]: { throws: 'connect ECONNREFUSED' },
      [url('c.example')]: { status: 503 },
    });
    const report = await new CdnCacheCoherenceDetector({ fetch: fake.impl }).audit('d', [
      t('a', 'a.example'),
      t('b', 'b.example'),
      t('c', 'c.example'),
    ]);
    const failed = report.findings.filter((f) => f.id === 'probe-failed');
    expect(failed.map((f) => f.targets[0])).toEqual(['b', 'c']);
    expect(failed[0]!.message).toBe('b: connect ECONNREFUSED');
    expect(failed[1]!.message).toBe('c: HTTP 503');
    expect(report.ok).toBe(false);
    expect(report.probes[1]).toMatchObject({ ok: false, error: 'connect ECONNREFUSED' });
    expect(report.probes[2]).toMatchObject({ ok: false, status: 503 });
  });

  it('reports a redirect without following it', async () => {
    const fake = fakeFetch({
      [url('a.example')]: { status: 301, headers: { location: 'https://elsewhere.example/' } },
      [url('b.example')]: { headers: GOOD },
    });
    const report = await new CdnCacheCoherenceDetector({ fetch: fake.impl }).audit('d', [
      t('a', 'a.example'),
      t('b', 'b.example'),
    ]);
    const f = report.findings.find((x) => x.id === 'redirect')!;
    expect(f).toMatchObject({ severity: 'warning', targets: ['a'] });
    expect(f.message).toContain('redirected (301) to https://elsewhere.example/');
    expect(fake.calls.map((c) => c.url)).not.toContain('https://elsewhere.example/');
    const noLocation = fakeFetch({ [url('a.example')]: { status: 302 } });
    const r2 = await new CdnCacheCoherenceDetector({ fetch: noLocation.impl }).audit('d', [
      t('a', 'a.example'),
    ]);
    expect(r2.findings.find((x) => x.id === 'redirect')!.message).toContain('an unknown location');
  });

  it('notes when too few endpoints answered to compare', async () => {
    const fake = fakeFetch({ [url('a.example')]: { headers: GOOD } });
    const report = await new CdnCacheCoherenceDetector({ fetch: fake.impl }).audit('d', [
      t('a', 'a.example'),
    ]);
    const f = report.findings.find((x) => x.id === 'too-few-probes')!;
    expect(f).toMatchObject({ severity: 'info', targets: ['a'] });
    expect(report.ok).toBe(true);
  });

  it('refuses an unsafe URL without making a request', async () => {
    const fake = fakeFetch({});
    const report = await new CdnCacheCoherenceDetector({ fetch: fake.impl }).audit('d', [
      { name: 'bad', url: 'http://example.org/x' },
    ]);
    expect(report.probes[0]!.error).toContain('must use https');
    expect(fake.calls).toHaveLength(0);
  });

  it('stops reading a response over the size cap', async () => {
    const fake = fakeFetch({ [url('big.example')]: { body: 'x'.repeat(5000), headers: GOOD } });
    const detector = new CdnCacheCoherenceDetector({ fetch: fake.impl, maxBytes: 1000 });
    const report = await detector.audit('d', [t('big', 'big.example')]);
    expect(report.probes[0]!.error).toBe('response is larger than 1000 bytes');
    expect(report.probes[0]!.sha256).toBeUndefined();
  });

  it('keeps no more requests in flight than the concurrency limit', async () => {
    const edges: Record<string, FakeEdge> = {};
    const targets = Array.from({ length: 9 }, (_, i) => {
      edges[url(`e${i}.example`)] = { headers: { 'cache-control': 'max-age=60', etag: '"v"' } };
      return t(`e${i}`, `e${i}.example`);
    });
    const fake = fakeFetch(edges);
    const report = await new CdnCacheCoherenceDetector({ fetch: fake.impl, concurrency: 3 }).audit(
      'd',
      targets,
    );
    expect(fake.maxInFlight()).toBeLessThanOrEqual(3);
    expect(report.probes.map((p) => p.target.name)).toEqual(targets.map((x) => x.name));
    const serial = fakeFetch(edges);
    await new CdnCacheCoherenceDetector({ fetch: serial.impl, concurrency: 0 }).audit(
      'd',
      targets.slice(0, 3),
    );
    expect(serial.maxInFlight()).toBe(1);
  });

  it('times a slow endpoint out', async () => {
    const slow = (async (_input: URL | string, init?: RequestInit) =>
      new Promise<Response>((_resolve, reject) => {
        init?.signal?.addEventListener('abort', () =>
          reject(new Error('The operation was aborted')),
        );
      })) as unknown as typeof fetch;
    const report = await new CdnCacheCoherenceDetector({ fetch: slow, timeoutMs: 20 }).audit('d', [
      t('slow', 'slow.example'),
    ]);
    expect(report.probes[0]!.error).toMatch(/abort/i);
  });

  it('uses the global fetch when none is injected', () => {
    expect(new CdnCacheCoherenceDetector()).toBeInstanceOf(CdnCacheCoherenceDetector);
  });

  it('reads a response that has no body as empty', async () => {
    const noBody = (async () => ({
      status: 200,
      headers: new Headers({ etag: '"e"', 'cache-control': 'max-age=60' }),
      body: null,
    })) as unknown as typeof fetch;
    const report = await new CdnCacheCoherenceDetector({ fetch: noBody }).audit('d', [
      t('empty', 'empty.example'),
    ]);
    expect(report.probes[0]).toMatchObject({ bytes: 0 });
  });
});

describe('rendering', () => {
  it('prints the matrix, the verdict and the findings', async () => {
    const fake = fakeFetch({
      [url('a.example')]: {
        body: BODY_A,
        headers: { ...GOOD, 'cf-cache-status': 'HIT', age: '12' },
      },
      [url('b.example')]: {
        body: BODY_B,
        headers: { ...GOOD, 'access-control-allow-origin': 'https://w.example' },
      },
    });
    const report = await new CdnCacheCoherenceDetector({ fetch: fake.impl }).audit(
      'anchor.example',
      [t('public', 'a.example'), t('pop', 'b.example')],
    );
    const text = renderCdnReport(report);
    expect(text).toContain('CDN cache coherence for anchor.example');
    expect(text).toMatch(/endpoint\s+status\s+sha256\s+etag\s+ttl\s+age\s+cache\s+cdn/);
    expect(text).toMatch(/public\s+200\s+[0-9a-f]{12}\s+"v1"\s+300s\s+12s\s+HIT\s+Cloudflare/);
    expect(text).toContain('The endpoints DO NOT agree.');
    expect(text).toContain('[error]');
  });

  it('prints dashes for a failed probe and the coherent verdict', async () => {
    const fake = fakeFetch({
      [url('a.example')]: { headers: GOOD },
      [url('b.example')]: { throws: 'boom' },
    });
    const report = await new CdnCacheCoherenceDetector({ fetch: fake.impl }).audit('d', [
      t('a', 'a.example'),
      t('b', 'b.example'),
    ]);
    const text = renderCdnReport(report);
    expect(text).toMatch(/b\s+error\s+-\s+-\s+-\s+-\s+-\s+-/);
    expect(text).toContain('All answering endpoints serve the same file.');
    const clean = renderCdnReport({ ...report, findings: [] });
    expect(clean).not.toContain('[');
  });

  it('analyzes finished probes without a network', () => {
    const detector = new CdnCacheCoherenceDetector();
    const probe = (name: string, sha: string): CdnProbeResult => ({
      target: { name, url: url(name) },
      ok: true,
      status: 200,
      sha256: sha,
      cacheControl: parseCacheControl('max-age=60'),
      etag: '"v"',
    });
    const report = detector.analyze('d', [probe('a', 'aa'), probe('b', 'aa')]);
    expect(report.coherent).toBe(true);
    expect(report.digests).toEqual([{ sha256: 'aa', targets: ['a', 'b'] }]);
  });
});

describe('fetchWithHost', () => {
  afterEach(() => {
    vi.unstubAllGlobals();
  });

  async function listen(handler: Parameters<typeof createServer>[1]) {
    const server = createServer(handler);
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    const url = `http://127.0.0.1:${(server.address() as AddressInfo).port}/x`;
    return { url, close: () => server.close() };
  }

  it('uses the global fetch when no Host header is set', async () => {
    const stub = vi.fn(async () => new Response('hi'));
    vi.stubGlobal('fetch', stub);
    const response = await fetchWithHost('http://127.0.0.1:1/x', { headers: { Accept: '*/*' } });
    expect(await response.text()).toBe('hi');
    expect(stub).toHaveBeenCalledTimes(1);
    await fetchWithHost('http://127.0.0.1:1/x');
    expect(stub).toHaveBeenCalledTimes(2);
  });

  it('sends the Host header, passes status, headers and body through, and never follows redirects', async () => {
    const seen: { host?: string; method?: string }[] = [];
    const server = await listen((req, res) => {
      seen.push({ host: req.headers.host, method: req.method });
      if (req.url === '/x') {
        res
          .writeHead(200, {
            etag: '"e"',
            'set-cookie': ['a=1', 'b=2'],
            'content-type': 'text/plain',
          })
          .end('body');
      }
    });
    const ok = await fetchWithHost(server.url, {
      method: 'GET',
      headers: { Host: 'anchor.example', Accept: '*/*' },
    });
    expect(ok.status).toBe(200);
    expect(ok.headers.get('etag')).toBe('"e"');
    expect(ok.headers.get('set-cookie')).toContain('a=1');
    expect(await ok.text()).toBe('body');
    expect(seen[0]).toEqual({ host: 'anchor.example', method: 'GET' });
    const defaultMethod = await fetchWithHost(server.url, { headers: { Host: 'other.example' } });
    await defaultMethod.text();
    expect(seen[1]!.method).toBe('GET');
    server.close();
  });

  it('returns an empty body for 304 and 204, and a redirect as it is', async () => {
    const server = await listen((req, res) => {
      const status = Number(new URL(req.url ?? '/', 'http://x').searchParams.get('s'));
      res.writeHead(status, status === 301 ? { location: 'https://elsewhere.example/' } : {}).end();
    });
    for (const status of [304, 204]) {
      const r = await fetchWithHost(`${server.url}?s=${status}`, {
        headers: { Host: 'a.example' },
      });
      expect(r.status).toBe(status);
      expect(r.body).toBeNull();
    }
    const redirect = await fetchWithHost(`${server.url}?s=301`, { headers: { Host: 'a.example' } });
    expect(redirect.status).toBe(301);
    expect(redirect.headers.get('location')).toBe('https://elsewhere.example/');
    await redirect.body?.cancel();
    server.close();
  });

  it('rejects on a connection error, over http and https, and on abort', async () => {
    await expect(
      fetchWithHost('http://127.0.0.1:1/x', { headers: { Host: 'a.example' } }),
    ).rejects.toThrow();
    await expect(
      fetchWithHost('https://127.0.0.1:1/x', { headers: { Host: 'a.example:8443' } }),
    ).rejects.toThrow();
    const hang = await listen(() => undefined);
    await expect(
      fetchWithHost(hang.url, { headers: { Host: 'a.example' }, signal: AbortSignal.timeout(30) }),
    ).rejects.toThrow();
    hang.close();
  });

  it('is what the detector uses by default, so an edge can be reached under a site name', async () => {
    const hosts: string[] = [];
    const server = await listen((req, res) => {
      hosts.push(String(req.headers.host));
      res.writeHead(200, { 'cache-control': 'max-age=60', etag: '"v"' }).end('data');
    });
    const result = await new CdnCacheCoherenceDetector().probe({
      name: 'edge',
      url: server.url,
      hostHeader: 'anchor.example',
    });
    expect(result.ok).toBe(true);
    expect(hosts).toEqual(['anchor.example', 'anchor.example']);
    server.close();
  });
});

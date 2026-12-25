/**
 * Cache coherence of `/.well-known/stellar.toml` behind one or more CDNs.
 *
 * When an anchor rotates a signing key behind a CDN, regional edge nodes can keep serving the
 * old file until their cache expires, so SEP-10 verification fails intermittently depending on
 * where the wallet is. This module fetches the file from the public name and from any number of
 * extra edge endpoints, compares their SHA-256 digests and validators, and checks that the cache
 * headers let a revocation propagate quickly:
 *
 * - **Split brain**: probes returned different content. The probes that serve the older
 *   `Last-Modified` are named as the stale ones.
 * - **Long TTL**: `max-age`, `s-maxage` or `stale-while-revalidate` above the limit (one hour by
 *   default) delays an emergency key revocation by that long.
 * - **No validators or no 304**: without `ETag`/`Last-Modified` and working conditional requests
 *   every revalidation downloads the whole file.
 * - **Cached CORS without `Vary: Origin`**: a CDN that stores an `Access-Control-Allow-Origin`
 *   chosen per request, without `Vary: Origin`, serves one site's CORS answer to every other.
 *
 * Network use is bounded: at most `concurrency` requests in flight, a timeout on each request, a
 * cap on the bytes read from each response, and manual redirects (a redirect is reported, not
 * followed, so a probe never leaves the host it was aimed at). All requests go through an
 * injectable `fetch`, so tests never touch the network.
 */
import { createHash } from 'node:crypto';
import { request as httpRequest } from 'node:http';
import { request as httpsRequest } from 'node:https';
import { Readable } from 'node:stream';

export type CdnSeverity = 'error' | 'warning' | 'info';

export interface CdnProbeTarget {
  /** Label shown in the matrix, such as `public` or `edge-fra`. */
  name: string;
  /** The full URL of the file on that endpoint. */
  url: string;
  /** Sent as the `Host` header, to reach a named site through an IP address or edge hostname. */
  hostHeader?: string;
}

export interface ParsedCacheControl {
  maxAge?: number;
  sMaxAge?: number;
  staleWhileRevalidate?: number;
  noStore: boolean;
  noCache: boolean;
  isPrivate: boolean;
}

export interface CdnProbeResult {
  target: CdnProbeTarget;
  ok: boolean;
  status?: number;
  error?: string;
  sha256?: string;
  bytes?: number;
  etag?: string;
  lastModified?: string;
  age?: number;
  cacheControl?: ParsedCacheControl;
  /** `HIT`, `MISS`, `STALE`, ... from `CF-Cache-Status` or `X-Cache`. */
  cacheStatus?: string;
  cdn?: string;
  vary?: string;
  allowOrigin?: string;
  /** Result of the conditional request: 304 means validators work. */
  conditional?: { status: number; supported: boolean };
}

export interface CdnFinding {
  id:
    | 'probe-failed'
    | 'redirect'
    | 'split-brain'
    | 'etag-mismatch'
    | 'ttl-too-long'
    | 'no-cache-control'
    | 'no-validators'
    | 'no-conditional'
    | 'cors-missing-vary'
    | 'serving-stale'
    | 'too-few-probes';
  severity: CdnSeverity;
  message: string;
  /** The probe names the finding is about. */
  targets: string[];
}

export interface CdnCoherenceReport {
  domain: string;
  probes: CdnProbeResult[];
  /** Distinct content digests, with the probes that served each. */
  digests: { sha256: string; targets: string[]; lastModified?: string }[];
  coherent: boolean;
  findings: CdnFinding[];
  /** `false` when any finding is an error. */
  ok: boolean;
}

export interface CdnDetectorOptions {
  fetch?: typeof fetch;
  /** Per-request timeout in milliseconds. Default 8000. */
  timeoutMs?: number;
  /** Requests in flight at once. Default 4. */
  concurrency?: number;
  /** Most bytes read from one response. Default 1 MiB. */
  maxBytes?: number;
  /** Longest acceptable TTL in seconds. Default 3600. */
  maxTtlSeconds?: number;
}

/** Parses the directives of a `Cache-Control` header that matter here. */
export function parseCacheControl(value: string | null | undefined): ParsedCacheControl {
  const out: ParsedCacheControl = { noStore: false, noCache: false, isPrivate: false };
  for (const part of (value ?? '').split(',')) {
    const [rawName, rawValue] = part.trim().toLowerCase().split('=');
    const name = (rawName as string).trim();
    const seconds = rawValue === undefined ? undefined : Number(rawValue.replace(/"/g, ''));
    const number =
      seconds !== undefined && Number.isInteger(seconds) && seconds >= 0 ? seconds : undefined;
    if (name === 'max-age' && number !== undefined) out.maxAge = number;
    else if (name === 's-maxage' && number !== undefined) out.sMaxAge = number;
    else if (name === 'stale-while-revalidate' && number !== undefined) {
      out.staleWhileRevalidate = number;
    } else if (name === 'no-store') out.noStore = true;
    else if (name === 'no-cache') out.noCache = true;
    else if (name === 'private') out.isPrivate = true;
  }
  return out;
}

/** The longest a shared cache may serve the file without asking the origin, in seconds. */
export function effectiveTtl(cc: ParsedCacheControl): number {
  if (cc.noStore || cc.noCache || cc.isPrivate) return 0;
  const fresh = cc.sMaxAge ?? cc.maxAge ?? 0;
  return fresh + (cc.staleWhileRevalidate ?? 0);
}

/** Names the CDN from its diagnostic headers. */
export function identifyCdn(headers: Headers): string | undefined {
  const xCache = (headers.get('x-cache') ?? '').toLowerCase();
  const via = (headers.get('via') ?? '').toLowerCase();
  const server = (headers.get('server') ?? '').toLowerCase();
  if (headers.has('cf-cache-status') || headers.has('cf-ray')) return 'Cloudflare';
  if (xCache.includes('cloudfront') || via.includes('cloudfront') || headers.has('x-amz-cf-id')) {
    return 'CloudFront';
  }
  if (
    headers.has('x-served-by') ||
    server.includes('fastly') ||
    headers.has('x-fastly-request-id')
  ) {
    return 'Fastly';
  }
  if (server.includes('akamai') || headers.has('x-akamai-request-id')) return 'Akamai';
  return undefined;
}

function cacheStatusOf(headers: Headers): string | undefined {
  const cf = headers.get('cf-cache-status');
  if (cf !== null) return cf.toUpperCase();
  const x = headers.get('x-cache');
  if (x !== null) return x.split(/[,\s]+/)[0]?.toUpperCase() || undefined;
  return undefined;
}

async function readCapped(response: Response, maxBytes: number): Promise<Uint8Array> {
  const reader = response.body?.getReader();
  if (reader === undefined) return new Uint8Array(0);
  const chunks: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > maxBytes) {
      await reader.cancel();
      throw new Error(`response is larger than ${maxBytes} bytes`);
    }
    chunks.push(value);
  }
  const body = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    body.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return body;
}

/** Checks a probe URL is an http(s) URL without credentials, and https unless loopback. */
export function assertProbeUrl(value: string): URL {
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    throw new Error(`"${value}" is not a valid URL`);
  }
  if (url.username !== '' || url.password !== '') {
    throw new Error(`"${value}" must not carry credentials`);
  }
  const loopback =
    url.hostname === 'localhost' || url.hostname === '127.0.0.1' || url.hostname === '[::1]';
  if (url.protocol !== 'https:' && !(url.protocol === 'http:' && loopback)) {
    throw new Error(`"${value}" must use https`);
  }
  return url;
}

/**
 * `fetch` cannot set the `Host` header or the TLS server name, which are what reach one site
 * through an edge's IP address or hostname. A request that carries a `Host` header is therefore
 * made with node's own http(s) client (redirects are never followed, bodies are streamed so the
 * size cap still applies); every other request goes through the global `fetch`.
 */
export async function fetchWithHost(
  input: URL | string,
  init: RequestInit = {},
): Promise<Response> {
  const headers = new Headers(init.headers);
  const host = headers.get('host');
  if (host === null) return fetch(input, init);
  const url = new URL(String(input));
  const send = url.protocol === 'https:' ? httpsRequest : httpRequest;
  return new Promise<Response>((resolve, reject) => {
    const req = send(
      url,
      {
        method: init.method ?? 'GET',
        headers: Object.fromEntries(headers),
        servername: host.replace(/:\d+$/u, ''),
        signal: init.signal ?? undefined,
      },
      (res) => {
        const status = res.statusCode as number;
        const responseHeaders = new Headers();
        for (const [name, value] of Object.entries(res.headers)) {
          for (const item of [value].flat()) responseHeaders.append(name, String(item));
        }
        const empty = status === 204 || status === 304;
        if (empty) res.resume();
        resolve(
          new Response(empty ? null : (Readable.toWeb(res) as ReadableStream), {
            status,
            headers: responseHeaders,
          }),
        );
      },
    );
    req.on('error', reject);
    req.end();
  });
}

export class CdnCacheCoherenceDetector {
  private readonly doFetch: (input: URL | string, init?: RequestInit) => Promise<Response>;
  private readonly timeoutMs: number;
  private readonly concurrency: number;
  private readonly maxBytes: number;
  private readonly maxTtl: number;

  constructor(options: CdnDetectorOptions = {}) {
    this.doFetch = options.fetch ?? fetchWithHost;
    this.timeoutMs = options.timeoutMs ?? 8000;
    this.concurrency = Math.max(1, options.concurrency ?? 4);
    this.maxBytes = options.maxBytes ?? 1024 * 1024;
    this.maxTtl = options.maxTtlSeconds ?? 3600;
  }

  /** Probes one endpoint: the file itself, then a conditional request for it. */
  async probe(target: CdnProbeTarget): Promise<CdnProbeResult> {
    const headers: Record<string, string> = { Accept: 'application/toml, text/plain, */*' };
    if (target.hostHeader !== undefined) headers.Host = target.hostHeader;
    try {
      assertProbeUrl(target.url);
      const response = await this.request(target.url, headers);
      const result: CdnProbeResult = {
        target,
        ok: response.status === 200,
        status: response.status,
      };
      const h = response.headers;
      const etag = h.get('etag');
      const lastModified = h.get('last-modified');
      const age = Number(h.get('age'));
      if (etag !== null) result.etag = etag;
      if (lastModified !== null) result.lastModified = lastModified;
      if (h.has('age') && Number.isInteger(age) && age >= 0) result.age = age;
      result.cacheControl = parseCacheControl(h.get('cache-control'));
      const cacheStatus = cacheStatusOf(h);
      if (cacheStatus !== undefined) result.cacheStatus = cacheStatus;
      const cdn = identifyCdn(h);
      if (cdn !== undefined) result.cdn = cdn;
      if (h.has('vary')) result.vary = h.get('vary') as string;
      if (h.has('access-control-allow-origin')) {
        result.allowOrigin = h.get('access-control-allow-origin') as string;
      }
      if (response.status >= 300 && response.status < 400) {
        result.error = `redirected (${response.status}) to ${h.get('location') ?? 'an unknown location'}`;
        await response.body?.cancel();
        return result;
      }
      const body = await readCapped(response, this.maxBytes);
      result.bytes = body.byteLength;
      result.sha256 = createHash('sha256').update(body).digest('hex');
      if (!result.ok) result.error = `HTTP ${response.status}`;
      if (result.ok && (etag !== null || lastModified !== null)) {
        const conditional: Record<string, string> = { ...headers };
        if (etag !== null) conditional['If-None-Match'] = etag;
        else conditional['If-Modified-Since'] = lastModified as string;
        const second = await this.request(target.url, conditional);
        await second.body?.cancel();
        result.conditional = { status: second.status, supported: second.status === 304 };
      }
      return result;
    } catch (error) {
      return { target, ok: false, error: (error as Error).message };
    }
  }

  private async request(url: string, headers: Record<string, string>): Promise<Response> {
    return this.doFetch(url, {
      method: 'GET',
      headers,
      redirect: 'manual',
      signal: AbortSignal.timeout(this.timeoutMs),
    });
  }

  /** Probes `targets` with bounded concurrency and compares what they returned. */
  async audit(domain: string, targets: readonly CdnProbeTarget[]): Promise<CdnCoherenceReport> {
    const probes: CdnProbeResult[] = new Array(targets.length);
    let next = 0;
    const worker = async (): Promise<void> => {
      while (next < targets.length) {
        const i = next++;
        probes[i] = await this.probe(targets[i] as CdnProbeTarget);
      }
    };
    await Promise.all(Array.from({ length: Math.min(this.concurrency, targets.length) }, worker));
    return this.analyze(domain, probes);
  }

  /** Pure analysis of finished probes. */
  analyze(domain: string, probes: readonly CdnProbeResult[]): CdnCoherenceReport {
    const findings: CdnFinding[] = [];
    const answered = probes.filter((p) => p.sha256 !== undefined);

    for (const p of probes) {
      if (p.error !== undefined) {
        const redirect = p.status !== undefined && p.status >= 300 && p.status < 400;
        findings.push({
          id: redirect ? 'redirect' : 'probe-failed',
          severity: redirect ? 'warning' : 'error',
          message: `${p.target.name}: ${p.error}`,
          targets: [p.target.name],
        });
      }
    }

    const groups = new Map<string, CdnProbeResult[]>();
    for (const p of answered) {
      const list = groups.get(p.sha256 as string) ?? [];
      list.push(p);
      groups.set(p.sha256 as string, list);
    }
    const digests = [...groups.entries()].map(([sha256, list]) => {
      const modified = list.map((p) => p.lastModified).find((m) => m !== undefined);
      return {
        sha256,
        targets: list.map((p) => p.target.name),
        ...(modified !== undefined ? { lastModified: modified } : {}),
      };
    });

    if (answered.length < 2) {
      findings.push({
        id: 'too-few-probes',
        severity: 'info',
        message:
          'Fewer than two endpoints answered, so no comparison between edges was possible. Add --edge-urls.',
        targets: answered.map((p) => p.target.name),
      });
    }
    const coherent = digests.length <= 1;
    if (!coherent) {
      const dated = digests
        .map((d) => ({
          d,
          time: d.lastModified !== undefined ? Date.parse(d.lastModified) : Number.NaN,
        }))
        .filter((x) => Number.isFinite(x.time));
      const newest =
        dated.length === digests.length ? Math.max(...dated.map((x) => x.time)) : undefined;
      const stale =
        newest === undefined
          ? []
          : dated.filter((x) => x.time < newest).flatMap((x) => x.d.targets);
      const split = digests
        .map((d) => `${d.sha256.slice(0, 12)} (${d.targets.join(', ')})`)
        .join(' vs ');
      findings.push({
        id: 'split-brain',
        severity: 'error',
        message: `Endpoints serve different files: ${split}.${stale.length > 0 ? ` Stale: ${stale.join(', ')} (older Last-Modified).` : ''}`,
        targets: digests.flatMap((d) => d.targets),
      });
    } else {
      const etags = new Set(answered.map((p) => p.etag).filter((e) => e !== undefined));
      if (etags.size > 1) {
        findings.push({
          id: 'etag-mismatch',
          severity: 'info',
          message: `The content is identical but ETags differ (${[...etags].join(', ')}); a conditional request to another edge will not return 304.`,
          targets: answered.map((p) => p.target.name),
        });
      }
    }

    for (const p of answered) {
      const name = p.target.name;
      const cc = p.cacheControl as ParsedCacheControl;
      const ttl = effectiveTtl(cc);
      const hasHeader =
        cc.maxAge !== undefined ||
        cc.sMaxAge !== undefined ||
        cc.noStore ||
        cc.noCache ||
        cc.isPrivate;
      if (!hasHeader) {
        findings.push({
          id: 'no-cache-control',
          severity: 'info',
          message: `${name}: no Cache-Control header, so each cache decides how long to keep the file`,
          targets: [name],
        });
      }
      if (ttl > this.maxTtl) {
        findings.push({
          id: 'ttl-too-long',
          severity: 'warning',
          message: `${name}: the file may be cached for up to ${ttl}s (max-age ${cc.maxAge ?? '-'}, s-maxage ${cc.sMaxAge ?? '-'}, stale-while-revalidate ${cc.staleWhileRevalidate ?? '-'}); a key revocation can take that long to reach users. Keep it at or below ${this.maxTtl}s`,
          targets: [name],
        });
      }
      if (p.etag === undefined && p.lastModified === undefined) {
        findings.push({
          id: 'no-validators',
          severity: 'warning',
          message: `${name}: neither ETag nor Last-Modified, so caches cannot revalidate cheaply`,
          targets: [name],
        });
      } else if (p.conditional !== undefined && !p.conditional.supported) {
        findings.push({
          id: 'no-conditional',
          severity: 'warning',
          message: `${name}: a conditional request returned ${p.conditional.status} instead of 304 Not Modified, so revalidation downloads the whole file`,
          targets: [name],
        });
      }
      if (p.allowOrigin !== undefined && p.allowOrigin !== '*' && ttl > 0) {
        const vary = (p.vary ?? '').toLowerCase();
        if (!vary.split(',').some((v) => v.trim() === 'origin' || v.trim() === '*')) {
          findings.push({
            id: 'cors-missing-vary',
            severity: 'error',
            message: `${name}: Access-Control-Allow-Origin is "${p.allowOrigin}" (chosen per request) on a cacheable response without "Vary: Origin"; the CDN can serve one site's CORS answer to every other site`,
            targets: [name],
          });
        }
      }
      if (p.cacheStatus !== undefined && /STALE|REVALIDATED|EXPIRED/.test(p.cacheStatus)) {
        findings.push({
          id: 'serving-stale',
          severity: 'warning',
          message: `${name}: cache status ${p.cacheStatus}${p.age !== undefined ? ` (age ${p.age}s)` : ''}: this edge is serving a copy it considers stale`,
          targets: [name],
        });
      }
    }

    return {
      domain,
      probes: [...probes],
      digests,
      coherent,
      findings,
      ok: findings.every((f) => f.severity !== 'error'),
    };
  }
}

/** Renders the coherence matrix: one row per endpoint, then the findings. */
export function renderCdnReport(report: CdnCoherenceReport): string {
  const lines: string[] = [`CDN cache coherence for ${report.domain}`, ''];
  const header = ['endpoint', 'status', 'sha256', 'etag', 'ttl', 'age', 'cache', 'cdn'];
  const rows = report.probes.map((p) => [
    p.target.name,
    p.status !== undefined ? String(p.status) : 'error',
    p.sha256 !== undefined ? p.sha256.slice(0, 12) : '-',
    p.etag ?? '-',
    p.cacheControl !== undefined ? `${effectiveTtl(p.cacheControl)}s` : '-',
    p.age !== undefined ? `${p.age}s` : '-',
    p.cacheStatus ?? '-',
    p.cdn ?? '-',
  ]);
  const widths = header.map((h, c) =>
    Math.max(h.length, ...rows.map((r) => (r[c] as string).length)),
  );
  const row = (cells: string[]) =>
    `  ${cells.map((c, i) => c.padEnd(widths[i] as number)).join('  ')}`.trimEnd();
  lines.push(row(header));
  for (const r of rows) lines.push(row(r));
  lines.push(
    '',
    report.coherent
      ? 'All answering endpoints serve the same file.'
      : 'The endpoints DO NOT agree.',
  );
  if (report.findings.length > 0) {
    lines.push('');
    for (const f of report.findings) lines.push(`  [${f.severity}] ${f.message}`);
  }
  return `${lines.join('\n').trimEnd()}\n`;
}

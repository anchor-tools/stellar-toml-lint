/**
 * HTTP Archive (HAR 1.2) capture-and-replay offline regression harness.
 *
 * Records live HTTP exchanges (method, URL, headers, status, body, timings)
 * into W3C HAR 1.2 JSON with automatic PII/credential header redaction
 * (`Authorization`, `Cookie`, `Set-Cookie`), and replays them deterministically
 * offline without touching the network.
 */
import { mkdir, readFile, writeFile } from 'node:fs/promises';
import { dirname } from 'node:path';

export const REDACTED_VALUE = '[REDACTED]';

export const SENSITIVE_HEADERS = new Set(['authorization', 'cookie', 'set-cookie']);

export interface HarNameValue {
  name: string;
  value: string;
}

export interface HarCookie {
  name: string;
  value: string;
}

export interface HarPostData {
  mimeType: string;
  text: string;
}

export interface HarRequest {
  method: string;
  url: string;
  httpVersion: string;
  cookies: HarCookie[];
  headers: HarNameValue[];
  queryString: HarNameValue[];
  postData?: HarPostData;
  headersSize: number;
  bodySize: number;
}

export interface HarContent {
  size: number;
  mimeType: string;
  text: string;
}

export interface HarResponse {
  status: number;
  statusText: string;
  httpVersion: string;
  cookies: HarCookie[];
  headers: HarNameValue[];
  content: HarContent;
  redirectURL: string;
  headersSize: number;
  bodySize: number;
}

export interface HarTimings {
  blocked: number;
  dns: number;
  connect: number;
  send: number;
  wait: number;
  receive: number;
  ssl: number;
}

export interface HarEntry {
  startedDateTime: string;
  time: number;
  request: HarRequest;
  response: HarResponse;
  cache: Record<string, never>;
  timings: HarTimings;
}

export interface HarLog {
  version: '1.2';
  creator: {
    name: string;
    version: string;
  };
  entries: HarEntry[];
}

export interface HarArchive {
  log: HarLog;
}

export interface HarReplayOptions {
  /** Optional header names (case-insensitive) that must also match during replay. */
  matchHeaders?: readonly string[];
  /** Creator metadata embedded in recorded HAR archives. */
  creatorName?: string;
  creatorVersion?: string;
}

export class HarCacheMissError extends Error {
  readonly method: string;
  readonly url: string;
  readonly normalizedUrl: string;
  readonly availableEntries: string[];

  constructor(method: string, url: string, normalizedUrl: string, availableEntries: string[]) {
    const sample =
      availableEntries.length > 0
        ? ` Recorded entries (${availableEntries.length}): ${availableEntries.slice(0, 5).join(', ')}`
        : ' Archive contains no recorded entries.';
    super(
      `HAR replay cache miss: no recorded response for ${method} ${url} (normalized: ${normalizedUrl}). Offline replay will not fall back to the live network.${sample}`,
    );
    this.name = 'HarCacheMissError';
    this.method = method;
    this.url = url;
    this.normalizedUrl = normalizedUrl;
    this.availableEntries = availableEntries;
  }
}

/**
 * Normalizes a URL for deterministic matching:
 * lowercases scheme & host, removes default ports (:80 for http, :443 for https),
 * sorts query parameters lexicographically, and strips the fragment.
 */
export function normalizeHarUrl(rawUrl: string): string {
  const parsed = new URL(rawUrl);
  parsed.hash = '';
  const entries = [...parsed.searchParams.entries()].sort(([aKey, aVal], [bKey, bVal]) =>
    aKey === bKey ? aVal.localeCompare(bVal) : aKey.localeCompare(bKey),
  );
  parsed.search = '';
  for (const [k, v] of entries) {
    parsed.searchParams.append(k, v);
  }
  return parsed.toString();
}

/** Redacts sensitive header values (`Authorization`, `Cookie`, `Set-Cookie`). */
export function redactHeaders(headers: readonly HarNameValue[]): HarNameValue[] {
  return headers.map((h) => ({
    name: h.name,
    value: SENSITIVE_HEADERS.has(h.name.toLowerCase()) ? REDACTED_VALUE : h.value,
  }));
}

function extractHeaders(input?: NonNullable<RequestInit['headers']>): HarNameValue[] {
  if (!input) return [];
  const h = new Headers(input);
  const result: HarNameValue[] = [];
  h.forEach((value, name) => {
    result.push({ name, value });
  });
  return result;
}

function extractQueryString(rawUrl: string): HarNameValue[] {
  const parsed = new URL(rawUrl);
  const out: HarNameValue[] = [];
  for (const [name, value] of parsed.searchParams.entries()) {
    out.push({ name, value });
  }
  return out;
}

function headersByteSize(headers: readonly HarNameValue[]): number {
  return headers.reduce(
    (sum, h) => sum + Buffer.byteLength(`${h.name}: ${h.value}\r\n`, 'utf8'),
    0,
  );
}

type FetchInput = Parameters<typeof fetch>[0];

function resolveRequestMeta(
  input: FetchInput,
  init?: RequestInit,
): { method: string; url: string; headers: HarNameValue[]; bodyText?: string } {
  if (input instanceof Request) {
    const method = (init?.method ?? input.method).toUpperCase();
    const headers = extractHeaders(init?.headers ?? input.headers);
    const bodyText =
      typeof init?.body === 'string'
        ? init.body
        : init?.body instanceof Uint8Array
          ? new TextDecoder().decode(init.body)
          : undefined;
    return { method, url: input.url, headers, bodyText };
  }
  const url = input instanceof URL ? input.toString() : input;
  const method = (init?.method ?? 'GET').toUpperCase();
  const headers = extractHeaders(init?.headers);
  const bodyText =
    typeof init?.body === 'string'
      ? init.body
      : init?.body instanceof Uint8Array
        ? new TextDecoder().decode(init.body)
        : undefined;
  return { method, url, headers, bodyText };
}

/**
 * Validates that a parsed JSON value conforms to the W3C HAR 1.2 envelope.
 */
export function parseHarArchive(json: string): HarArchive {
  let parsed: unknown;
  try {
    parsed = JSON.parse(json);
  } catch (err) {
    throw new Error(`Invalid HAR JSON: ${err instanceof Error ? err.message : String(err)}`, {
      cause: err,
    });
  }
  if (typeof parsed !== 'object' || parsed === null || !('log' in parsed)) {
    throw new Error('Invalid HAR 1.2 archive: missing top-level "log" object.');
  }
  const log = (parsed as { log: unknown }).log;
  if (typeof log !== 'object' || log === null) {
    throw new Error('Invalid HAR 1.2 archive: "log" must be an object.');
  }
  const record = log as Record<string, unknown>;
  if (record['version'] !== '1.2') {
    throw new Error(`Unsupported HAR version "${String(record['version'])}": expected HAR 1.2.`);
  }
  if (!Array.isArray(record['entries'])) {
    throw new Error('Invalid HAR 1.2 archive: "log.entries" must be an array.');
  }
  return parsed as HarArchive;
}

export class HarReplayEngine {
  private readonly archive: HarArchive;
  private readonly matchHeaders: readonly string[];
  private readonly replayCursor = new Map<string, number>();

  constructor(archive?: HarArchive, options: HarReplayOptions = {}) {
    this.archive = archive ?? {
      log: {
        version: '1.2',
        creator: {
          name: options.creatorName ?? 'stellar-toml-lint',
          version: options.creatorVersion ?? '0.1.0',
        },
        entries: [],
      },
    };
    this.matchHeaders = (options.matchHeaders ?? []).map((h) => h.toLowerCase());
  }

  /** Loads a HAR 1.2 archive from disk for deterministic offline replay. */
  static async fromFile(
    filePath: string,
    options: HarReplayOptions = {},
  ): Promise<HarReplayEngine> {
    const raw = await readFile(filePath, 'utf8');
    return new HarReplayEngine(parseHarArchive(raw), options);
  }

  /** Returns the underlying HAR 1.2 archive object. */
  getArchive(): HarArchive {
    return this.archive;
  }

  /** Serializes the HAR 1.2 archive to formatted JSON. */
  toJSON(): string {
    return `${JSON.stringify(this.archive, null, 2)}\n`;
  }

  /** Writes the recorded HAR 1.2 archive to disk, creating parent directories if needed. */
  async saveToFile(filePath: string): Promise<void> {
    await mkdir(dirname(filePath), { recursive: true });
    await writeFile(filePath, this.toJSON(), 'utf8');
  }

  /** Resets sequential replay cursors so an archive can be replayed again from the start. */
  reset(): void {
    this.replayCursor.clear();
  }

  /**
   * Wraps an underlying `fetch` implementation so every request and response
   * is recorded into this engine's HAR 1.2 archive with sensitive headers redacted.
   */
  createRecordingFetch(baseFetch: typeof fetch = fetch): typeof fetch {
    return async (input: FetchInput, init?: RequestInit): Promise<Response> => {
      const meta = resolveRequestMeta(input, init);
      const startedDateTime = new Date().toISOString();
      const t0 = performance.now();

      const response = await baseFetch(input, init);
      const waitEnd = performance.now();

      const bodyText = await response.clone().text();
      const receiveEnd = performance.now();

      const rawReqHeaders = meta.headers;
      const redactedReqHeaders = redactHeaders(rawReqHeaders);
      const rawRespHeaders = extractHeaders(response.headers);
      const redactedRespHeaders = redactHeaders(rawRespHeaders);

      const reqContentType =
        rawReqHeaders.find((h) => h.name.toLowerCase() === 'content-type')?.value ??
        'application/octet-stream';
      const respContentType =
        rawRespHeaders.find((h) => h.name.toLowerCase() === 'content-type')?.value ?? 'text/plain';
      const redirectURL =
        rawRespHeaders.find((h) => h.name.toLowerCase() === 'location')?.value ?? '';

      const waitMs = Math.max(0, Number((waitEnd - t0).toFixed(3)));
      const receiveMs = Math.max(0, Number((receiveEnd - waitEnd).toFixed(3)));
      const totalMs = Number((waitMs + receiveMs).toFixed(3));

      const entry: HarEntry = {
        startedDateTime,
        time: totalMs,
        request: {
          method: meta.method,
          url: meta.url,
          httpVersion: 'HTTP/1.1',
          cookies: [],
          headers: redactedReqHeaders,
          queryString: extractQueryString(meta.url),
          ...(meta.bodyText !== undefined
            ? { postData: { mimeType: reqContentType, text: meta.bodyText } }
            : {}),
          headersSize: headersByteSize(redactedReqHeaders),
          bodySize: meta.bodyText !== undefined ? Buffer.byteLength(meta.bodyText, 'utf8') : 0,
        },
        response: {
          status: response.status,
          statusText: response.statusText,
          httpVersion: 'HTTP/1.1',
          cookies: [],
          headers: redactedRespHeaders,
          content: {
            size: Buffer.byteLength(bodyText, 'utf8'),
            mimeType: respContentType,
            text: bodyText,
          },
          redirectURL,
          headersSize: headersByteSize(redactedRespHeaders),
          bodySize: Buffer.byteLength(bodyText, 'utf8'),
        },
        cache: {},
        timings: {
          blocked: -1,
          dns: -1,
          connect: -1,
          send: 0,
          wait: waitMs,
          receive: receiveMs,
          ssl: -1,
        },
      };

      this.archive.log.entries.push(entry);
      return response;
    };
  }

  /**
   * Returns a deterministic offline `fetch` implementation that serves responses
   * exclusively from the loaded HAR 1.2 archive. Throws `HarCacheMissError` on
   * any unrecorded request instead of touching the network.
   */
  createReplayFetch(): typeof fetch {
    return async (input: FetchInput, init?: RequestInit): Promise<Response> => {
      const meta = resolveRequestMeta(input, init);
      const normalized = normalizeHarUrl(meta.url);
      const matchKey = this.buildMatchKey(meta.method, normalized, meta.headers);

      const candidates = this.archive.log.entries.filter((entry) => {
        const entryMethod = entry.request.method.toUpperCase();
        const entryNormUrl = normalizeHarUrl(entry.request.url);
        if (entryMethod !== meta.method || entryNormUrl !== normalized) {
          return false;
        }
        return this.headersMatch(meta.headers, entry.request.headers);
      });

      if (candidates.length === 0) {
        const available = this.archive.log.entries.map(
          (e) => `${e.request.method.toUpperCase()} ${e.request.url}`,
        );
        throw new HarCacheMissError(meta.method, meta.url, normalized, available);
      }

      const idx = this.replayCursor.get(matchKey) ?? 0;
      const chosen = candidates[Math.min(idx, candidates.length - 1)]!;
      this.replayCursor.set(matchKey, idx + 1);

      const respHeaders = new Headers();
      for (const h of chosen.response.headers) {
        respHeaders.append(h.name, h.value);
      }

      const status = chosen.response.status;
      const body = status === 204 || status === 304 ? null : chosen.response.content.text;

      return new Response(body, {
        status,
        statusText: chosen.response.statusText,
        headers: respHeaders,
      });
    };
  }

  private buildMatchKey(
    method: string,
    normalizedUrl: string,
    headers: readonly HarNameValue[],
  ): string {
    if (this.matchHeaders.length === 0) return `${method} ${normalizedUrl}`;
    const headerSig = this.matchHeaders
      .map((name) => {
        const found = headers.find((h) => h.name.toLowerCase() === name);
        const val =
          found === undefined ? '' : SENSITIVE_HEADERS.has(name) ? REDACTED_VALUE : found.value;
        return `${name}=${val}`;
      })
      .join('&');
    return `${method} ${normalizedUrl} [${headerSig}]`;
  }

  private headersMatch(
    incoming: readonly HarNameValue[],
    recorded: readonly HarNameValue[],
  ): boolean {
    for (const name of this.matchHeaders) {
      const inc = incoming.find((h) => h.name.toLowerCase() === name);
      const rec = recorded.find((h) => h.name.toLowerCase() === name);
      const incVal =
        inc === undefined ? undefined : SENSITIVE_HEADERS.has(name) ? REDACTED_VALUE : inc.value;
      const recVal = rec === undefined ? undefined : rec.value;
      if (incVal !== recVal) return false;
    }
    return true;
  }
}

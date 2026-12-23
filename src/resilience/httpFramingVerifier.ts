/**
 * RFC 9112 HTTP/1.1 response framing verifier.
 *
 * Reverse proxies in front of anchor endpoints sometimes emit both
 * `Content-Length` and `Transfer-Encoding`, repeat `Content-Length` with
 * different values, send malformed chunk sizes, or leave trailing bytes after
 * the message. Those are the raw materials of CL.TE / TE.CL request smuggling
 * and of parser crashes in strict wallet clients.
 *
 * The parser is pure: it takes the bytes of one response and reports violations
 * with stable codes. It never allocates by a declared size: chunk sizes and
 * lengths are compared against what was actually received and against hard
 * caps, so a hostile `FFFFFFFF` chunk header costs nothing.
 *
 * The verifier is passive. It sends one ordinary `GET` with
 * `Connection: close` and reads what comes back, within a byte and time budget.
 * No smuggling payload is ever transmitted.
 */

import { connect as netConnect } from 'node:net';
import type { Socket } from 'node:net';
import { connect as tlsConnect } from 'node:tls';
import { parse as parseToml } from 'smol-toml';

export type FramingSeverity = 'error' | 'warning';

export const FRAMING_CODES = {
  clAndTe: 'RFC9112-6.3-CL-AND-TE',
  clConflict: 'RFC9112-6.3-CL-CONFLICT',
  clInvalid: 'RFC9110-8.6-CL-INVALID',
  teNotFinalChunked: 'RFC9112-6.1-TE-NOT-FINAL-CHUNKED',
  chunkSize: 'RFC9112-7.1-CHUNK-SIZE',
  chunkTooLarge: 'RFC9112-7.1-CHUNK-TOO-LARGE',
  chunkTerminator: 'RFC9112-7.1-CHUNK-TERMINATOR',
  prematureEof: 'RFC9112-7.1-PREMATURE-EOF',
  trailingBytes: 'RFC9112-6.3-TRAILING-BYTES',
  bodyShort: 'RFC9112-6.3-BODY-TRUNCATED',
  statusLine: 'RFC9112-4-STATUS-LINE',
  headerLine: 'RFC9112-5-HEADER-LINE',
  headerSpace: 'RFC9112-5.1-WHITESPACE-BEFORE-COLON',
  headerTooLarge: 'RFC9112-2.2-HEADER-BLOCK-TOO-LARGE',
  headerControl: 'RFC9110-5.5-CONTROL-CHARACTER',
  headerObsText: 'RFC9110-5.5-NON-ASCII',
  bareLf: 'RFC9112-2.2-BARE-LF',
  headerEof: 'RFC9112-2.2-HEADERS-INCOMPLETE',
  bodyTooLarge: 'RFC9112-BODY-CAP-EXCEEDED',
} as const;

export interface FramingViolation {
  code: string;
  severity: FramingSeverity;
  message: string;
}

export interface FramingLimits {
  /** Largest accepted status line plus header block, in bytes. Default 16 KiB. */
  maxHeaderBytes: number;
  /** Largest body (decoded) the parser will account for. Default 1 MiB. */
  maxBodyBytes: number;
  /** Largest number of hex digits in a chunk size. Default 8. */
  maxChunkSizeDigits: number;
}

export const DEFAULT_FRAMING_LIMITS: FramingLimits = {
  maxHeaderBytes: 16 * 1024,
  maxBodyBytes: 1024 * 1024,
  maxChunkSizeDigits: 8,
};

export interface FramingResult {
  status?: number;
  headers: [string, string][];
  /** `none`, `content-length`, `chunked` or `close-delimited`. */
  framing: 'none' | 'content-length' | 'chunked' | 'close-delimited';
  /** Decoded body length actually received. */
  bodyBytes: number;
  chunkCount: number;
  headerBytes: number;
  violations: FramingViolation[];
  recommendations: string[];
}

const CR = 13;
const LF = 10;

const RECOMMENDATIONS: Record<string, string> = {
  [FRAMING_CODES.clAndTe]:
    'Make the proxy strip Content-Length whenever Transfer-Encoding is present, or reject the message (RFC 9112 section 6.3).',
  [FRAMING_CODES.clConflict]:
    'Collapse duplicate Content-Length headers or fail the response; never forward conflicting lengths.',
  [FRAMING_CODES.clInvalid]:
    'Validate Content-Length as a plain decimal integer before forwarding.',
  [FRAMING_CODES.teNotFinalChunked]:
    'Ensure "chunked" is the final transfer coding or close the connection after the response.',
  [FRAMING_CODES.chunkSize]:
    'Reject chunk-size lines that are not hexadecimal and re-frame the body in the proxy.',
  [FRAMING_CODES.chunkTooLarge]:
    'Cap chunk sizes in the proxy so a huge declared chunk cannot be used to exhaust buffers.',
  [FRAMING_CODES.chunkTerminator]:
    'Require CRLF after every chunk; enable strict chunk parsing on the proxy and origin.',
  [FRAMING_CODES.prematureEof]:
    'Investigate origin timeouts or crashes that cut a chunked body short; clients cannot detect this on close-delimited reads.',
  [FRAMING_CODES.trailingBytes]:
    'Do not reuse connections for responses with trailing bytes; fix the origin writer that emits extra data.',
  [FRAMING_CODES.bodyShort]:
    'Make the origin send exactly Content-Length bytes, or switch to chunked encoding.',
  [FRAMING_CODES.statusLine]: 'Emit a status line of the form "HTTP/1.1 200 OK".',
  [FRAMING_CODES.headerLine]: 'Emit header fields as "name: value" lines terminated by CRLF.',
  [FRAMING_CODES.headerSpace]:
    'Reject whitespace between a header name and its colon; it is a classic smuggling vector.',
  [FRAMING_CODES.headerTooLarge]:
    'Limit response header size on the proxy (for example 16 KiB) and strip oversized headers.',
  [FRAMING_CODES.headerControl]:
    'Strip or reject header values with control characters; they enable header injection.',
  [FRAMING_CODES.headerObsText]:
    'Restrict header values to printable ASCII; opaque bytes confuse strict clients.',
  [FRAMING_CODES.bareLf]:
    'Require CRLF line endings in headers; bare LF is parsed differently by different intermediaries.',
  [FRAMING_CODES.headerEof]: 'The connection closed before the header block ended.',
  [FRAMING_CODES.bodyTooLarge]:
    'Raise the limit only for endpoints that legitimately return large bodies.',
};

/** Hex digit test on a char code. */
function isHex(code: number): boolean {
  return (code >= 48 && code <= 57) || (code >= 65 && code <= 70) || (code >= 97 && code <= 102);
}

/** Index of the first `\r\n\r\n` (or the bare-LF forms `\n\n` and `\n\r\n`) in `bytes`. */
function findHeaderEnd(
  bytes: Uint8Array,
): { end: number; next: number; bare: boolean } | undefined {
  for (let i = 0; i < bytes.length; i++) {
    if (bytes[i] === CR && bytes[i + 1] === LF && bytes[i + 2] === CR && bytes[i + 3] === LF) {
      return { end: i, next: i + 4, bare: false };
    }
    if (bytes[i] === LF && bytes[i + 1] === LF) return { end: i, next: i + 2, bare: true };
    if (bytes[i] === LF && bytes[i + 1] === CR && bytes[i + 2] === LF) {
      return { end: i, next: i + 3, bare: true };
    }
  }
  return undefined;
}

/** Splits a header block into lines, tolerating (and reporting) bare LF. */
function splitLines(text: string): { lines: string[]; bareLf: boolean } {
  let bareLf = false;
  const lines: string[] = [];
  let start = 0;
  for (let i = 0; i < text.length; i++) {
    if (text.charCodeAt(i) !== LF) continue;
    const crlf = i > start && text.charCodeAt(i - 1) === CR;
    if (!crlf) bareLf = true;
    lines.push(text.slice(start, crlf ? i - 1 : i));
    start = i + 1;
  }
  lines.push(text.slice(start));
  return { lines, bareLf };
}

/**
 * Checks the framing of one raw HTTP/1.1 response.
 *
 * `truncated` marks input that was cut by the reader's byte cap rather than by
 * the peer closing the connection; a cut body is then not reported as a framing
 * violation of the server.
 */
export function verifyHttpResponseFraming(
  bytes: Uint8Array,
  options: { limits?: Partial<FramingLimits>; truncated?: boolean } = {},
): FramingResult {
  const limits = { ...DEFAULT_FRAMING_LIMITS, ...options.limits };
  const violations: FramingViolation[] = [];
  const add = (code: string, severity: FramingSeverity, message: string): void => {
    violations.push({ code, severity, message });
  };
  const result: FramingResult = {
    headers: [],
    framing: 'none',
    bodyBytes: 0,
    chunkCount: 0,
    headerBytes: 0,
    violations,
    recommendations: [],
  };
  const finish = (): FramingResult => {
    const codes = [...new Set(violations.map((v) => v.code))];
    result.recommendations = codes.map((c) => RECOMMENDATIONS[c] as string);
    return result;
  };

  // ----- header block -------------------------------------------------------
  const scan = bytes.subarray(0, limits.maxHeaderBytes + 4);
  const boundary = findHeaderEnd(scan);
  if (boundary === undefined) {
    if (bytes.length > limits.maxHeaderBytes) {
      add(
        FRAMING_CODES.headerTooLarge,
        'error',
        `No end of headers within ${limits.maxHeaderBytes} bytes.`,
      );
    } else {
      add(FRAMING_CODES.headerEof, 'error', 'The response ended before the header block did.');
    }
    result.headerBytes = Math.min(bytes.length, limits.maxHeaderBytes);
    return finish();
  }
  result.headerBytes = boundary.next;
  if (boundary.end > limits.maxHeaderBytes) {
    add(
      FRAMING_CODES.headerTooLarge,
      'error',
      `Header block is ${boundary.end} bytes (limit ${limits.maxHeaderBytes}).`,
    );
    return finish();
  }

  const headerBytes = bytes.subarray(0, boundary.end);
  for (const byte of headerBytes) {
    if (byte >= 0x80) {
      add(FRAMING_CODES.headerObsText, 'warning', 'Header block contains non-ASCII bytes.');
      break;
    }
  }
  const { lines, bareLf } = splitLines(Buffer.from(headerBytes).toString('latin1'));
  if (bareLf || boundary.bare) {
    add(FRAMING_CODES.bareLf, 'error', 'Header lines are terminated by a bare LF instead of CRLF.');
  }

  const statusMatch = /^HTTP\/1\.[01] (\d{3})(?: .*)?$/.exec(lines[0] as string);
  if (statusMatch === null) {
    add(
      FRAMING_CODES.statusLine,
      'error',
      `Malformed status line "${printable(lines[0] as string)}".`,
    );
    return finish();
  }
  result.status = Number(statusMatch[1]);

  for (const line of lines.slice(1)) {
    const colon = line.indexOf(':');
    if (colon <= 0) {
      add(FRAMING_CODES.headerLine, 'error', `Header line without a name: "${printable(line)}".`);
      continue;
    }
    const name = line.slice(0, colon);
    if (/[ \t]$/.test(name)) {
      add(
        FRAMING_CODES.headerSpace,
        'error',
        `Whitespace between header name and colon in "${printable(line)}".`,
      );
    }
    const value = line.slice(colon + 1).trim();
    if (hasControl(value) || hasControl(name)) {
      add(
        FRAMING_CODES.headerControl,
        'error',
        `Control character in header "${printable(name.trim())}".`,
      );
    }
    result.headers.push([name.trim().toLowerCase(), value]);
  }

  // ----- framing headers ----------------------------------------------------
  const lengths = result.headers.filter(([n]) => n === 'content-length').map(([, v]) => v);
  const codings = result.headers
    .filter(([n]) => n === 'transfer-encoding')
    .flatMap(([, v]) => v.split(',').map((c) => c.trim().toLowerCase()))
    .filter((c) => c !== '');

  if (lengths.length > 0 && codings.length > 0) {
    add(
      FRAMING_CODES.clAndTe,
      'error',
      'Response carries both Content-Length and Transfer-Encoding.',
    );
  }

  let declaredLength: number | undefined;
  if (lengths.length > 0) {
    const distinct = new Set(lengths.flatMap((v) => v.split(',').map((p) => p.trim())));
    if (distinct.size > 1) {
      add(
        FRAMING_CODES.clConflict,
        'error',
        `Conflicting Content-Length values: ${[...distinct].map(printable).join(', ')}.`,
      );
    } else {
      const only = [...distinct][0] as string;
      if (/^\d{1,15}$/.test(only)) declaredLength = Number(only);
      else {
        add(FRAMING_CODES.clInvalid, 'error', `Invalid Content-Length "${printable(only)}".`);
      }
    }
  }

  const chunked = codings.includes('chunked');
  if (chunked && codings[codings.length - 1] !== 'chunked') {
    add(
      FRAMING_CODES.teNotFinalChunked,
      'error',
      `"chunked" is not the final transfer coding (${codings.join(', ')}).`,
    );
  }

  const status = result.status;
  const noBody = status < 200 || status === 204 || status === 304;
  const body = bytes.subarray(boundary.next);

  if (noBody) {
    result.framing = 'none';
    if (body.length > 0) {
      add(
        FRAMING_CODES.trailingBytes,
        'error',
        `${body.length} unexpected byte(s) follow a ${status} response that cannot have a body.`,
      );
    }
    return finish();
  }

  if (chunked) {
    result.framing = 'chunked';
    checkChunked(body, limits, options.truncated === true, result, add);
  } else if (declaredLength !== undefined) {
    result.framing = 'content-length';
    result.bodyBytes = Math.min(body.length, declaredLength);
    if (declaredLength > limits.maxBodyBytes) {
      add(
        FRAMING_CODES.bodyTooLarge,
        'warning',
        `Declared Content-Length ${declaredLength} exceeds the ${limits.maxBodyBytes} byte cap.`,
      );
    } else if (body.length < declaredLength && options.truncated !== true) {
      add(
        FRAMING_CODES.bodyShort,
        'error',
        `Content-Length is ${declaredLength} but only ${body.length} byte(s) arrived.`,
      );
    } else if (body.length > declaredLength) {
      add(
        FRAMING_CODES.trailingBytes,
        'error',
        `${body.length - declaredLength} byte(s) follow the ${declaredLength}-byte body.`,
      );
    }
  } else {
    result.framing = 'close-delimited';
    result.bodyBytes = body.length;
  }
  return finish();
}

function hasControl(value: string): boolean {
  for (let i = 0; i < value.length; i++) {
    const code = value.charCodeAt(i);
    if ((code < 0x20 && code !== 9) || code === 0x7f) return true;
  }
  return false;
}

/** Shortens and escapes untrusted text before it goes into a message. */
function printable(value: string): string {
  const clipped = value.length > 60 ? `${value.slice(0, 60)}...` : value;
  return clipped.replace(
    /[^\x20-\x7e]/g,
    (c) => `\\x${c.charCodeAt(0).toString(16).padStart(2, '0')}`,
  );
}

function checkChunked(
  body: Uint8Array,
  limits: FramingLimits,
  truncated: boolean,
  result: FramingResult,
  add: (code: string, severity: FramingSeverity, message: string) => void,
): void {
  let pos = 0;
  const eof = (what: string): void => {
    if (!truncated) add(FRAMING_CODES.prematureEof, 'error', `Response ended ${what}.`);
  };

  for (;;) {
    // chunk-size [; ext] CRLF
    let lineEnd = -1;
    for (let i = pos; i < body.length && i - pos <= limits.maxChunkSizeDigits + 1024; i++) {
      if (body[i] === LF) {
        lineEnd = i;
        break;
      }
    }
    if (lineEnd < 0) {
      if (body.length - pos > limits.maxChunkSizeDigits + 1024) {
        add(FRAMING_CODES.chunkSize, 'error', 'Chunk-size line is unreasonably long.');
      } else {
        eof('inside a chunk-size line');
      }
      return;
    }
    const crlf = lineEnd > pos && body[lineEnd - 1] === CR;
    if (!crlf) {
      add(FRAMING_CODES.chunkTerminator, 'error', 'Chunk-size line is not terminated by CRLF.');
      return;
    }
    const line = Buffer.from(body.subarray(pos, lineEnd - 1)).toString('latin1');
    const semicolon = line.indexOf(';');
    const digits = (semicolon < 0 ? line : line.slice(0, semicolon)).trimEnd();
    if (digits === '' || ![...digits].every((c) => isHex(c.charCodeAt(0)))) {
      add(FRAMING_CODES.chunkSize, 'error', `Invalid chunk size "${printable(digits)}".`);
      return;
    }
    if (digits.length > limits.maxChunkSizeDigits) {
      add(
        FRAMING_CODES.chunkTooLarge,
        'error',
        `Chunk size "${printable(digits)}" has more than ${limits.maxChunkSizeDigits} hex digits.`,
      );
      return;
    }
    const size = parseInt(digits, 16);
    pos = lineEnd + 1;

    if (size === 0) {
      checkTrailers(body, pos, truncated, result, add);
      return;
    }
    if (result.bodyBytes + size > limits.maxBodyBytes) {
      add(
        FRAMING_CODES.bodyTooLarge,
        'warning',
        `Chunked body exceeds the ${limits.maxBodyBytes} byte cap; stopped reading.`,
      );
      return;
    }
    if (pos + size > body.length) {
      result.bodyBytes += body.length - pos;
      eof('in the middle of a chunk');
      return;
    }
    result.bodyBytes += size;
    result.chunkCount++;
    pos += size;
    if (pos + 2 > body.length) {
      eof('before the chunk terminator');
      return;
    }
    if (body[pos] !== CR || body[pos + 1] !== LF) {
      add(FRAMING_CODES.chunkTerminator, 'error', 'Chunk data is not followed by CRLF.');
      return;
    }
    pos += 2;
  }
}

function checkTrailers(
  body: Uint8Array,
  start: number,
  truncated: boolean,
  result: FramingResult,
  add: (code: string, severity: FramingSeverity, message: string) => void,
): void {
  let pos = start;
  // Trailer fields end with an empty line.
  for (;;) {
    let lineEnd = -1;
    for (let i = pos; i < body.length; i++) {
      if (body[i] === LF) {
        lineEnd = i;
        break;
      }
    }
    if (lineEnd < 0) {
      if (!truncated)
        add(FRAMING_CODES.prematureEof, 'error', 'Response ended inside the trailer section.');
      return;
    }
    if (lineEnd === pos + 1 && body[pos] === CR) {
      pos = lineEnd + 1;
      break;
    }
    if (lineEnd === pos) {
      add(FRAMING_CODES.bareLf, 'error', 'Trailer section uses a bare LF.');
      return;
    }
    pos = lineEnd + 1;
  }
  if (pos < body.length) {
    add(
      FRAMING_CODES.trailingBytes,
      'error',
      `${body.length - pos} byte(s) follow the final chunk.`,
    );
  }
}

/** Fields of `stellar.toml` that name an HTTP(S) endpoint worth probing. */
export const ENDPOINT_FIELDS = [
  'FEDERATION_SERVER',
  'AUTH_SERVER',
  'TRANSFER_SERVER',
  'TRANSFER_SERVER_SEP0024',
  'KYC_SERVER',
  'WEB_AUTH_ENDPOINT',
  'DIRECT_PAYMENT_SERVER',
  'ANCHOR_QUOTE_SERVER',
  'URI_REQUEST_SIGNING_ENDPOINT',
  'HORIZON_URL',
] as const;

/** Endpoint URLs declared at the top level of a stellar.toml document. */
export function endpointsFromToml(source: string): { field: string; url: string }[] {
  const doc = parseToml(source) as Record<string, unknown>;
  const found: { field: string; url: string }[] = [];
  for (const field of ENDPOINT_FIELDS) {
    const value = doc[field];
    if (typeof value === 'string' && /^https?:\/\//i.test(value)) found.push({ field, url: value });
  }
  return found;
}

export interface RawResponse {
  bytes: Uint8Array;
  /** The read stopped because the byte cap was reached. */
  truncated: boolean;
}

export interface RawTarget {
  host: string;
  port: number;
  tls: boolean;
  /** Request target, e.g. `/.well-known/stellar.toml`. */
  path: string;
  hostHeader: string;
}

/** Fetches the raw bytes of one response. Replaceable for tests and other transports. */
export type RawTransport = (
  target: RawTarget,
  options: { timeoutMs: number; maxBytes: number },
) => Promise<RawResponse>;

export interface FramingVerifierOptions {
  transport?: RawTransport;
  limits?: Partial<FramingLimits>;
  timeoutMs?: number;
  /** Total bytes the socket reader accepts. Default header cap plus body cap. */
  maxBytes?: number;
}

export interface FramingAuditReport {
  url: string;
  field?: string;
  ok: boolean;
  result?: FramingResult;
  error?: string;
}

export function parseRawTarget(url: string): RawTarget {
  const parsed = new URL(url);
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new Error(`Only http(s) URLs can be audited, got ${parsed.protocol}`);
  }
  const tls = parsed.protocol === 'https:';
  return {
    host: parsed.hostname.replace(/^\[|\]$/g, ''),
    port: parsed.port === '' ? (tls ? 443 : 80) : Number(parsed.port),
    tls,
    path: `${parsed.pathname}${parsed.search}`,
    hostHeader: parsed.host,
  };
}

export interface SocketConnectors {
  net: typeof netConnect;
  tls: typeof tlsConnect;
}

/** Transport over a real TCP/TLS socket with a deadline and a hard byte cap. */
export function createSocketTransport(connectors: Partial<SocketConnectors> = {}): RawTransport {
  const net = connectors.net ?? netConnect;
  const tls = connectors.tls ?? tlsConnect;
  return (target, { timeoutMs, maxBytes }) =>
    new Promise<RawResponse>((resolve, reject) => {
      const chunks: Buffer[] = [];
      let total = 0;
      let settled = false;
      const done = (error: Error | undefined, truncated = false): void => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        socket.destroy();
        if (error !== undefined) reject(error);
        else resolve({ bytes: Buffer.concat(chunks), truncated });
      };
      const request =
        `GET ${target.path} HTTP/1.1\r\nHost: ${target.hostHeader}\r\n` +
        'User-Agent: stellar-toml-lint\r\nAccept: */*\r\nAccept-Encoding: identity\r\n' +
        'Connection: close\r\n\r\n';
      const socket: Socket = target.tls
        ? tls({ host: target.host, port: target.port, servername: target.host })
        : net({ host: target.host, port: target.port });
      const timer = setTimeout(() => done(new Error(`Timed out after ${timeoutMs}ms`)), timeoutMs);
      socket.on(target.tls ? 'secureConnect' : 'connect', () => socket.write(request));
      socket.on('data', (chunk: Buffer) => {
        const room = maxBytes - total;
        if (chunk.length >= room) {
          chunks.push(chunk.subarray(0, room));
          total += room;
          done(undefined, true);
          return;
        }
        chunks.push(chunk);
        total += chunk.length;
      });
      socket.on('end', () => done(undefined));
      socket.on('close', () => done(undefined));
      socket.on('error', (error) => done(error));
    });
}

export class HttpFramingVerifier {
  private readonly transport: RawTransport;
  private readonly limits: Partial<FramingLimits>;
  private readonly timeoutMs: number;
  private readonly maxBytes: number;

  constructor(options: FramingVerifierOptions = {}) {
    this.transport = options.transport ?? createSocketTransport();
    this.limits = options.limits ?? {};
    this.timeoutMs = options.timeoutMs ?? 5000;
    const merged = { ...DEFAULT_FRAMING_LIMITS, ...this.limits };
    this.maxBytes = options.maxBytes ?? merged.maxHeaderBytes + merged.maxBodyBytes + 4;
  }

  /** Verifies bytes that were captured elsewhere (a pcap, a fixture). */
  verifyBytes(bytes: Uint8Array, truncated = false): FramingResult {
    return verifyHttpResponseFraming(bytes, { limits: this.limits, truncated });
  }

  async audit(url: string, field?: string): Promise<FramingAuditReport> {
    const report: FramingAuditReport = {
      url,
      ok: false,
      ...(field === undefined ? {} : { field }),
    };
    try {
      const raw = await this.transport(parseRawTarget(url), {
        timeoutMs: this.timeoutMs,
        maxBytes: this.maxBytes,
      });
      report.result = this.verifyBytes(raw.bytes, raw.truncated);
      report.ok = !report.result.violations.some((v) => v.severity === 'error');
    } catch (error) {
      report.error = error instanceof Error ? error.message : String(error);
    }
    return report;
  }

  /** Audits every endpoint a stellar.toml declares, sequentially. */
  async auditToml(source: string): Promise<FramingAuditReport[]> {
    const reports: FramingAuditReport[] = [];
    for (const { field, url } of endpointsFromToml(source)) {
      reports.push(await this.audit(url, field));
    }
    return reports;
  }
}

export function renderFramingReports(reports: FramingAuditReport[]): string {
  const lines: string[] = [];
  for (const report of reports) {
    const label = report.field === undefined ? report.url : `${report.field} ${report.url}`;
    if (report.error !== undefined) {
      lines.push(`ERROR ${label}: ${report.error}`);
      continue;
    }
    const result = report.result as FramingResult;
    lines.push(
      `${report.ok ? 'OK   ' : 'FAIL '} ${label} (HTTP ${result.status ?? '?'}, ${result.framing}, ${result.bodyBytes} body bytes)`,
    );
    for (const v of result.violations)
      lines.push(`  ${v.severity.toUpperCase()} ${v.code}: ${v.message}`);
    for (const r of result.recommendations) lines.push(`  hint: ${r}`);
  }
  if (lines.length === 0) lines.push('No endpoints to audit.');
  return `${lines.join('\n')}\n`;
}

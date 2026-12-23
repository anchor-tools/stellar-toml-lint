/**
 * Content-encoding verifier and decompression-bomb guard.
 *
 * A `stellar.toml` is a few kilobytes, and SEP-1 caps it at 100 KB. A hostile or
 * broken domain can still answer with a 10 KB gzip or Brotli payload that
 * expands to gigabytes, or label plain text as `gzip`, or compress twice. The
 * guard decodes through `node:zlib` streams and aborts the moment the output
 * crosses a size or an expansion-ratio cap, so memory use is bounded by the cap
 * plus one stream chunk no matter what the payload claims.
 *
 * Failures are typed: {@link DecompressionLimitError} for a crossed cap and
 * {@link ContentEncodingError} for an encoding that is unsupported or broken.
 * Mislabelled but harmless bodies come back as findings instead.
 */

import * as nodeZlib from 'node:zlib';
import type { Transform } from 'node:stream';
import * as nodeHttp from 'node:http';
import * as nodeHttps from 'node:https';
import type { IncomingHttpHeaders } from 'node:http';

/** SEP-1: a stellar.toml must not exceed 100 KB. */
export const SEP1_MAX_BYTES = 100 * 1024;

/** Default largest tolerated decompressed-to-compressed ratio. */
export const DEFAULT_MAX_RATIO = 100;

/**
 * The ratio cap only applies once this many bytes were produced: a 40-byte gzip
 * of a 1 KB file is a legitimate 25:1 and tiny outputs cannot hurt anyone.
 */
export const DEFAULT_RATIO_FLOOR_BYTES = 4096;

export type Coding = 'gzip' | 'deflate' | 'br' | 'zstd';
export type Signature = 'gzip' | 'zlib' | 'zstd' | 'text' | 'unknown';

export class DecompressionLimitError extends Error {
  override readonly name = 'DecompressionLimitError';
  constructor(
    readonly limit: 'size' | 'ratio',
    readonly observed: number,
    readonly max: number,
    message: string,
  ) {
    super(message);
  }
}

export type EncodingErrorKind = 'unsupported' | 'corrupt';

export class ContentEncodingError extends Error {
  override readonly name = 'ContentEncodingError';
  constructor(
    readonly kind: EncodingErrorKind,
    message: string,
    options?: { cause?: unknown },
  ) {
    super(message, options);
  }
}

export interface EncodingFinding {
  code: string;
  severity: 'error' | 'warning';
  message: string;
}

export const ENCODING_CODES = {
  plainLabeled: 'encoding/plain-text-labeled-compressed',
  mismatch: 'encoding/signature-mismatch',
  doubleCompressed: 'encoding/double-compressed',
  stacked: 'encoding/stacked-codings',
  rawDeflate: 'encoding/raw-deflate',
  status: 'encoding/http-status',
} as const;

/** The subset of `node:zlib` the guard needs, so tests can substitute it. */
export interface ZlibLike {
  createGunzip(options?: { chunkSize?: number }): Transform;
  createInflate(options?: { chunkSize?: number }): Transform;
  createInflateRaw(options?: { chunkSize?: number }): Transform;
  createBrotliDecompress(options?: { chunkSize?: number }): Transform;
  createZstdDecompress?(options?: { chunkSize?: number }): Transform;
}

export interface GuardOptions {
  /** Largest decompressed size. Default {@link SEP1_MAX_BYTES}. */
  maxDecompressedBytes?: number;
  /** Largest decompressed / wire ratio. Default {@link DEFAULT_MAX_RATIO}. */
  maxRatio?: number;
  /** See {@link DEFAULT_RATIO_FLOOR_BYTES}. */
  ratioFloorBytes?: number;
  /** Stream output chunk size; bounds how far past a cap a stream can run. */
  chunkSize?: number;
  zlib?: ZlibLike;
}

export interface DecodeResult {
  body: Uint8Array;
  encodings: Coding[];
  wireBytes: number;
  decodedBytes: number;
  /** decodedBytes / wireBytes, 1 for an empty body. */
  ratio: number;
  findings: EncodingFinding[];
  ok: boolean;
}

/** Recognises compressed containers by their leading bytes, and plain text. */
export function detectSignature(bytes: Uint8Array): Signature {
  if (bytes.length >= 2 && bytes[0] === 0x1f && bytes[1] === 0x8b) return 'gzip';
  if (
    bytes.length >= 4 &&
    bytes[0] === 0x28 &&
    bytes[1] === 0xb5 &&
    bytes[2] === 0x2f &&
    bytes[3] === 0xfd
  ) {
    return 'zstd';
  }
  // Text first: the two-byte zlib header check alone also accepts a few
  // printable pairs, and real zlib payloads are never valid UTF-8 text.
  if (looksLikeText(bytes)) return 'text';
  if (
    bytes.length >= 2 &&
    ((bytes[0] as number) & 0x0f) === 8 &&
    (bytes[0] as number) >> 4 <= 7 &&
    ((bytes[1] as number) & 0x20) === 0 &&
    (((bytes[0] as number) << 8) | (bytes[1] as number)) % 31 === 0
  ) {
    return 'zlib';
  }
  return 'unknown';
}

/** True when the first 512 bytes are UTF-8 text without control characters. */
function looksLikeText(bytes: Uint8Array): boolean {
  if (bytes.length === 0) return false;
  let text: string;
  try {
    text = new TextDecoder('utf-8', { fatal: true }).decode(bytes.subarray(0, 512), {
      stream: true,
    });
  } catch {
    return false;
  }
  for (const char of text) {
    const code = char.codePointAt(0) as number;
    if ((code < 0x20 && code !== 9 && code !== 10 && code !== 13) || code === 0x7f) return false;
  }
  return true;
}

/** Parses a `Content-Encoding` value into codings in the order they were applied. */
export function parseContentEncoding(header: string | undefined): Coding[] {
  if (header === undefined) return [];
  const codings: Coding[] = [];
  for (const raw of header.split(',')) {
    const name = raw.trim().toLowerCase();
    if (name === '' || name === 'identity') continue;
    if (name === 'gzip' || name === 'x-gzip') codings.push('gzip');
    else if (name === 'deflate' || name === 'br' || name === 'zstd') codings.push(name);
    else throw new ContentEncodingError('unsupported', `Unsupported Content-Encoding "${name}".`);
  }
  return codings;
}

const EXPECTED_SIGNATURE: Record<'gzip' | 'deflate' | 'zstd', Signature> = {
  gzip: 'gzip',
  deflate: 'zlib',
  zstd: 'zstd',
};

export class SafeDecompressionGuard {
  readonly maxDecompressedBytes: number;
  readonly maxRatio: number;
  private readonly ratioFloorBytes: number;
  private readonly chunkSize: number;
  private readonly zlib: ZlibLike;

  constructor(options: GuardOptions = {}) {
    this.maxDecompressedBytes = options.maxDecompressedBytes ?? SEP1_MAX_BYTES;
    this.maxRatio = options.maxRatio ?? DEFAULT_MAX_RATIO;
    this.ratioFloorBytes = options.ratioFloorBytes ?? DEFAULT_RATIO_FLOOR_BYTES;
    this.chunkSize = options.chunkSize ?? 4096;
    this.zlib = options.zlib ?? nodeZlib;
    if (!Number.isInteger(this.maxDecompressedBytes) || this.maxDecompressedBytes < 1) {
      throw new Error('maxDecompressedBytes must be a positive integer.');
    }
    if (!(this.maxRatio >= 1)) throw new Error('maxRatio must be at least 1.');
    if (!Number.isInteger(this.chunkSize) || this.chunkSize < 64) {
      throw new Error('chunkSize must be an integer of at least 64.');
    }
  }

  /** Codings this runtime can decode. `zstd` depends on the Node.js version. */
  supportedCodings(): Coding[] {
    const codings: Coding[] = ['gzip', 'deflate', 'br'];
    if (this.zlib.createZstdDecompress !== undefined) codings.push('zstd');
    return codings;
  }

  /**
   * Decodes `bytes` according to `contentEncoding`, enforcing both caps.
   * Throws {@link DecompressionLimitError} or {@link ContentEncodingError};
   * label problems are reported in `findings`.
   */
  async decode(bytes: Uint8Array, contentEncoding?: string): Promise<DecodeResult> {
    const codings = parseContentEncoding(contentEncoding);
    const findings: EncodingFinding[] = [];
    const wireBytes = bytes.length;
    this.assertSize(wireBytes, 'response body');

    if (codings.length > 1) {
      findings.push({
        code: ENCODING_CODES.stacked,
        severity: 'warning',
        message: `Content-Encoding stacks ${codings.length} codings (${codings.join(', ')}).`,
      });
    }

    let current: Uint8Array = bytes;
    let labelled = true;
    for (const coding of [...codings].reverse()) {
      const step = await this.decodeStage(coding, current, wireBytes, findings);
      if (step === undefined) {
        labelled = false;
        break;
      }
      current = step;
    }

    if (labelled) {
      const signature = detectSignature(current);
      if (signature === 'gzip' || signature === 'zlib' || signature === 'zstd') {
        findings.push({
          code: ENCODING_CODES.doubleCompressed,
          severity: 'error',
          message: `The decoded body is still a ${signature} stream; the response was compressed twice.`,
        });
      }
    }

    return {
      body: current,
      encodings: codings,
      wireBytes,
      decodedBytes: current.length,
      ratio: wireBytes === 0 ? 1 : current.length / wireBytes,
      findings,
      ok: !findings.some((f) => f.severity === 'error'),
    };
  }

  /** Decodes a stellar.toml body into text under the SEP-1 size rule. */
  async decodeStellarToml(
    bytes: Uint8Array,
    contentEncoding?: string,
  ): Promise<DecodeResult & { text: string }> {
    const result = await this.decode(bytes, contentEncoding);
    return { ...result, text: new TextDecoder().decode(result.body) };
  }

  private assertSize(size: number, what: string): void {
    if (size > this.maxDecompressedBytes) {
      const sep1 =
        this.maxDecompressedBytes === SEP1_MAX_BYTES
          ? ' (SEP-1 limits stellar.toml to 100 KB)'
          : '';
      throw new DecompressionLimitError(
        'size',
        size,
        this.maxDecompressedBytes,
        `The ${what} is ${size} bytes, above the ${this.maxDecompressedBytes} byte limit${sep1}.`,
      );
    }
  }

  /** Returns the decoded bytes, or `undefined` when the label was wrong and decoding stopped. */
  private async decodeStage(
    coding: Coding,
    input: Uint8Array,
    wireBytes: number,
    findings: EncodingFinding[],
  ): Promise<Uint8Array | undefined> {
    const signature = detectSignature(input);
    let useRawDeflate = false;

    if (coding !== 'br') {
      const expected = EXPECTED_SIGNATURE[coding];
      if (signature !== expected) {
        if (coding === 'deflate' && signature === 'unknown') {
          useRawDeflate = true;
          findings.push({
            code: ENCODING_CODES.rawDeflate,
            severity: 'warning',
            message:
              'Content-Encoding deflate carries a raw DEFLATE stream without the zlib wrapper.',
          });
        } else {
          return this.mislabelled(coding, signature, findings);
        }
      }
    }

    try {
      return await this.inflate(coding, useRawDeflate, input, wireBytes);
    } catch (error) {
      if (coding === 'br' && error instanceof ContentEncodingError && error.kind === 'corrupt') {
        if (signature !== 'unknown') return this.mislabelled(coding, signature, findings);
      }
      throw error;
    }
  }

  private mislabelled(
    coding: Coding,
    signature: Signature,
    findings: EncodingFinding[],
  ): undefined {
    if (signature === 'text') {
      findings.push({
        code: ENCODING_CODES.plainLabeled,
        severity: 'error',
        message: `The body is labelled Content-Encoding: ${coding} but is plain text.`,
      });
    } else if (signature === 'unknown') {
      throw new ContentEncodingError(
        'corrupt',
        `The body is labelled ${coding} but has no ${coding} signature.`,
      );
    } else {
      findings.push({
        code: ENCODING_CODES.mismatch,
        severity: 'error',
        message: `The body is labelled ${coding} but carries a ${signature} signature.`,
      });
    }
    return undefined;
  }

  private createStream(coding: Coding, raw: boolean): Transform {
    const options = { chunkSize: this.chunkSize };
    switch (coding) {
      case 'gzip':
        return this.zlib.createGunzip(options);
      case 'deflate':
        return raw ? this.zlib.createInflateRaw(options) : this.zlib.createInflate(options);
      case 'br':
        return this.zlib.createBrotliDecompress(options);
      case 'zstd': {
        if (this.zlib.createZstdDecompress === undefined) {
          throw new ContentEncodingError(
            'unsupported',
            'zstd decoding is not available in this Node.js version.',
          );
        }
        return this.zlib.createZstdDecompress(options);
      }
    }
  }

  private inflate(
    coding: Coding,
    raw: boolean,
    input: Uint8Array,
    wireBytes: number,
  ): Promise<Uint8Array> {
    const stream = this.createStream(coding, raw);
    const ratioCap = Math.max(wireBytes, 1) * this.maxRatio;
    return new Promise<Uint8Array>((resolve, reject) => {
      const chunks: Buffer[] = [];
      let total = 0;
      const abort = (error: Error): void => {
        stream.destroy();
        reject(error);
      };
      stream.on('data', (chunk: Buffer) => {
        total += chunk.length;
        if (total > this.maxDecompressedBytes) {
          abort(
            new DecompressionLimitError(
              'size',
              total,
              this.maxDecompressedBytes,
              `Decompression aborted: output passed ${this.maxDecompressedBytes} bytes${
                this.maxDecompressedBytes === SEP1_MAX_BYTES
                  ? ' (SEP-1 limits stellar.toml to 100 KB)'
                  : ''
              }.`,
            ),
          );
        } else if (total > this.ratioFloorBytes && total > ratioCap) {
          abort(
            new DecompressionLimitError(
              'ratio',
              total / Math.max(wireBytes, 1),
              this.maxRatio,
              `Decompression aborted: expansion passed ${this.maxRatio}:1 (${wireBytes} bytes in).`,
            ),
          );
        } else {
          chunks.push(chunk);
        }
      });
      stream.on('end', () => resolve(Buffer.concat(chunks)));
      stream.on('error', (error) => {
        reject(
          new ContentEncodingError('corrupt', `Invalid ${coding} data: ${error.message}`, {
            cause: error,
          }),
        );
      });
      stream.end(input);
    });
  }
}

// ----- live audit --------------------------------------------------------------

export interface HttpResponseBytes {
  status: number;
  headers: IncomingHttpHeaders;
  body: Uint8Array;
  /** The read stopped at the byte cap. */
  truncated: boolean;
}

export type GuardTransport = (
  url: string,
  headers: Record<string, string>,
  options: { timeoutMs: number; maxBytes: number },
) => Promise<HttpResponseBytes>;

export interface HttpModules {
  http: Pick<typeof nodeHttp, 'request'>;
  https: Pick<typeof nodeHttps, 'request'>;
}

/**
 * Fetches without letting the runtime decompress, so the guard sees the bytes
 * the server really sent. Reads at most `maxBytes` and gives up after `timeoutMs`.
 */
export function createHttpTransport(modules: Partial<HttpModules> = {}): GuardTransport {
  const httpModule = modules.http ?? nodeHttp;
  const httpsModule = modules.https ?? nodeHttps;
  return (url, headers, { timeoutMs, maxBytes }) =>
    new Promise<HttpResponseBytes>((resolve, reject) => {
      const target = new URL(url);
      if (target.protocol !== 'http:' && target.protocol !== 'https:') {
        reject(new Error(`Only http(s) URLs can be audited, got ${target.protocol}`));
        return;
      }
      const chunks: Buffer[] = [];
      let total = 0;
      const request = (target.protocol === 'https:' ? httpsModule : httpModule).request(
        target,
        { method: 'GET', headers },
        (response) => {
          const finish = (truncated: boolean): void => {
            clearTimeout(timer);
            response.destroy();
            resolve({
              status: response.statusCode as number,
              headers: response.headers,
              body: Buffer.concat(chunks),
              truncated,
            });
          };
          response.on('data', (chunk: Buffer) => {
            const room = maxBytes - total;
            if (chunk.length > room) {
              chunks.push(chunk.subarray(0, room));
              total += room;
              finish(true);
              return;
            }
            chunks.push(chunk);
            total += chunk.length;
          });
          response.on('end', () => finish(false));
          response.on('error', fail);
        },
      );
      const fail = (error: Error): void => {
        // A promise ignores later settlements, so a late error after a
        // truncated read is harmless.
        clearTimeout(timer);
        request.destroy();
        reject(error);
      };
      const timer = setTimeout(() => fail(new Error(`Timed out after ${timeoutMs}ms`)), timeoutMs);
      request.on('error', fail);
      request.end();
    });
}

export interface CompressionAuditReport {
  url: string;
  status?: number;
  contentEncoding?: string;
  /** What the guard allowed; present when decoding completed. */
  decode?: Omit<DecodeResult, 'body'>;
  error?: { name: string; message: string; limit?: 'size' | 'ratio' };
  findings: EncodingFinding[];
  ok: boolean;
}

export interface CompressionAuditorOptions extends GuardOptions {
  transport?: GuardTransport;
  timeoutMs?: number;
  /** Cap on bytes read off the wire. Default 1 MiB. */
  maxWireBytes?: number;
}

export class CompressionAuditor {
  readonly guard: SafeDecompressionGuard;
  private readonly transport: GuardTransport;
  private readonly timeoutMs: number;
  private readonly maxWireBytes: number;

  constructor(options: CompressionAuditorOptions = {}) {
    this.guard = new SafeDecompressionGuard(options);
    this.transport = options.transport ?? createHttpTransport();
    this.timeoutMs = options.timeoutMs ?? 10_000;
    this.maxWireBytes = options.maxWireBytes ?? 1024 * 1024;
  }

  async audit(url: string): Promise<CompressionAuditReport> {
    const report: CompressionAuditReport = { url, findings: [], ok: false };
    try {
      const response = await this.transport(
        url,
        {
          'accept-encoding': this.guard.supportedCodings().join(', '),
          'user-agent': 'stellar-toml-lint',
        },
        { timeoutMs: this.timeoutMs, maxBytes: this.maxWireBytes },
      );
      report.status = response.status;
      const header = response.headers['content-encoding'];
      const contentEncoding = Array.isArray(header) ? header.join(', ') : header;
      if (contentEncoding !== undefined) report.contentEncoding = contentEncoding;
      if (response.status < 200 || response.status >= 300) {
        report.findings.push({
          code: ENCODING_CODES.status,
          severity: 'warning',
          message: `The server answered HTTP ${response.status}.`,
        });
      }
      if (response.truncated) {
        throw new DecompressionLimitError(
          'size',
          this.maxWireBytes,
          this.maxWireBytes,
          `The response body is larger than the ${this.maxWireBytes} byte read cap.`,
        );
      }
      const decoded = await this.guard.decode(response.body, contentEncoding);
      report.decode = {
        encodings: decoded.encodings,
        wireBytes: decoded.wireBytes,
        decodedBytes: decoded.decodedBytes,
        ratio: decoded.ratio,
        findings: decoded.findings,
        ok: decoded.ok,
      };
      report.findings.push(...decoded.findings);
    } catch (error) {
      const err = error instanceof Error ? error : new Error(String(error));
      report.error = {
        name: err.name,
        message: err.message,
        ...(err instanceof DecompressionLimitError ? { limit: err.limit } : {}),
      };
    }
    report.ok = report.error === undefined && !report.findings.some((f) => f.severity === 'error');
    return report;
  }
}

export function renderCompressionReport(report: CompressionAuditReport): string {
  const lines = [`${report.ok ? 'OK  ' : 'FAIL'} ${report.url}`];
  if (report.status !== undefined) lines.push(`  HTTP ${report.status}`);
  lines.push(`  Content-Encoding: ${report.contentEncoding ?? '(none)'}`);
  if (report.decode !== undefined) {
    lines.push(
      `  ${report.decode.wireBytes} bytes on the wire -> ${report.decode.decodedBytes} decoded (ratio ${report.decode.ratio.toFixed(1)}:1)`,
    );
  }
  for (const f of report.findings)
    lines.push(`  ${f.severity.toUpperCase()} ${f.code}: ${f.message}`);
  if (report.error !== undefined)
    lines.push(`  ERROR ${report.error.name}: ${report.error.message}`);
  return `${lines.join('\n')}\n`;
}

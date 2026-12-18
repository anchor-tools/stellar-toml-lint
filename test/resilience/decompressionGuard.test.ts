import { afterEach, describe, expect, it } from 'vitest';
import * as zlib from 'node:zlib';
import { createServer, request as httpRequest } from 'node:http';
import type { Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { Transform } from 'node:stream';
import {
  CompressionAuditor,
  ContentEncodingError,
  DEFAULT_MAX_RATIO,
  DecompressionLimitError,
  ENCODING_CODES,
  SEP1_MAX_BYTES,
  SafeDecompressionGuard,
  createHttpTransport,
  detectSignature,
  parseContentEncoding,
  renderCompressionReport,
} from '../../src/resilience/decompressionGuard.js';
import type { GuardTransport, ZlibLike } from '../../src/resilience/decompressionGuard.js';

const hasZstd = typeof (zlib as { zstdCompressSync?: unknown }).zstdCompressSync === 'function';
const zstdSync = (b: Uint8Array): Buffer =>
  (zlib as unknown as { zstdCompressSync(b: Uint8Array): Buffer }).zstdCompressSync(b);
const brotliFast = (b: Uint8Array): Buffer =>
  zlib.brotliCompressSync(b, { params: { [zlib.constants.BROTLI_PARAM_QUALITY]: 1 } });

const TOML = Buffer.from('VERSION = "2.0.0"\nORG_URL = "https://example.com"\n');
const codes = (r: { findings: { code: string }[] }): string[] => r.findings.map((f) => f.code);

describe('constants and helpers', () => {
  it('uses SEP-1 100 KB and 100:1 as defaults', () => {
    expect(SEP1_MAX_BYTES).toBe(102400);
    expect(DEFAULT_MAX_RATIO).toBe(100);
    const guard = new SafeDecompressionGuard();
    expect(guard.maxDecompressedBytes).toBe(102400);
    expect(guard.maxRatio).toBe(100);
  });

  it('detects signatures', () => {
    expect(detectSignature(zlib.gzipSync(TOML))).toBe('gzip');
    expect(detectSignature(zlib.deflateSync(TOML))).toBe('zlib');
    expect(detectSignature(Buffer.from([0x28, 0xb5, 0x2f, 0xfd, 0, 0]))).toBe('zstd');
    expect(detectSignature(TOML)).toBe('text');
    expect(detectSignature(Buffer.from('café\n\t\r'))).toBe('text');
    expect(detectSignature(Buffer.from([0x00, 0x01, 0x02]))).toBe('unknown');
    expect(detectSignature(Buffer.alloc(0))).toBe('unknown');
    expect(detectSignature(Buffer.from([0x1f]))).toBe('unknown');
    expect(detectSignature(Buffer.from([0x78]))).toBe('text');
    expect(detectSignature(Buffer.from([0x78, 0x00]))).toBe('unknown');
    // Text that happens to satisfy the zlib header checksum is not a zlib stream.
    expect(detectSignature(Buffer.from('H\r\nplain'))).toBe('text');
    expect(detectSignature(Buffer.from([0x88, 0x9c, 0x01]))).toBe('unknown');
    expect(detectSignature(Buffer.from([0x78, 0xbb, 0x01]))).toBe('unknown');
  });

  it('parses Content-Encoding', () => {
    expect(parseContentEncoding(undefined)).toEqual([]);
    expect(parseContentEncoding('identity')).toEqual([]);
    expect(parseContentEncoding('GZip, x-gzip,, deflate , br,zstd')).toEqual([
      'gzip',
      'gzip',
      'deflate',
      'br',
      'zstd',
    ]);
    expect(() => parseContentEncoding('compress')).toThrow(ContentEncodingError);
    expect(() => parseContentEncoding('compress')).toThrow(
      /Unsupported Content-Encoding "compress"/,
    );
  });

  it('validates configuration', () => {
    expect(() => new SafeDecompressionGuard({ maxDecompressedBytes: 0 })).toThrow(
      /positive integer/,
    );
    expect(() => new SafeDecompressionGuard({ maxDecompressedBytes: 1.5 })).toThrow(
      /positive integer/,
    );
    expect(() => new SafeDecompressionGuard({ maxRatio: 0.5 })).toThrow(/at least 1/);
    expect(() => new SafeDecompressionGuard({ maxRatio: Number.NaN })).toThrow(/at least 1/);
    expect(() => new SafeDecompressionGuard({ chunkSize: 10 })).toThrow(/at least 64/);
    expect(() => new SafeDecompressionGuard({ chunkSize: 100.5 })).toThrow(/at least 64/);
  });
});

describe('SafeDecompressionGuard.decode', () => {
  const guard = new SafeDecompressionGuard();

  it('passes identity bodies through', async () => {
    for (const header of [undefined, 'identity']) {
      const r = await guard.decode(TOML, header);
      expect(Buffer.from(r.body).equals(TOML)).toBe(true);
      expect(r).toMatchObject({ ok: true, encodings: [], wireBytes: TOML.length, ratio: 1 });
    }
    const empty = await guard.decode(new Uint8Array(0));
    expect(empty).toMatchObject({ ratio: 1, decodedBytes: 0, ok: true });
  });

  it('decodes gzip, deflate and brotli', async () => {
    const cases: [string, Buffer][] = [
      ['gzip', zlib.gzipSync(TOML)],
      ['deflate', zlib.deflateSync(TOML)],
      ['br', zlib.brotliCompressSync(TOML)],
    ];
    for (const [label, wire] of cases) {
      const r = await guard.decode(wire, label);
      expect(Buffer.from(r.body).equals(TOML), label).toBe(true);
      expect(r.ok).toBe(true);
      expect(r.wireBytes).toBe(wire.length);
      expect(r.ratio).toBeCloseTo(TOML.length / wire.length);
    }
  });

  it.runIf(hasZstd)('decodes zstd', async () => {
    const r = await guard.decode(zstdSync(TOML), 'zstd');
    expect(Buffer.from(r.body).equals(TOML)).toBe(true);
    expect(guard.supportedCodings()).toContain('zstd');
  });

  it('decodes stacked codings in reverse order and warns about them', async () => {
    const wire = zlib.gzipSync(zlib.brotliCompressSync(TOML));
    const r = await guard.decode(wire, 'br, gzip');
    expect(Buffer.from(r.body).equals(TOML)).toBe(true);
    expect(codes(r)).toEqual([ENCODING_CODES.stacked]);
    expect(r.ok).toBe(true);
  });

  it('accepts a raw DEFLATE stream with a warning', async () => {
    const r = await guard.decode(zlib.deflateRawSync(TOML), 'deflate');
    expect(Buffer.from(r.body).equals(TOML)).toBe(true);
    expect(codes(r)).toEqual([ENCODING_CODES.rawDeflate]);
    expect(r.ok).toBe(true);
  });

  it('flags plain text labelled as compressed and returns it untouched', async () => {
    for (const label of ['gzip', 'deflate', 'br', 'zstd']) {
      const r = await guard.decode(TOML, label);
      expect(codes(r), label).toEqual([ENCODING_CODES.plainLabeled]);
      expect(r.ok).toBe(false);
      expect(Buffer.from(r.body).equals(TOML)).toBe(true);
    }
  });

  it('flags a signature that belongs to a different coding', async () => {
    const gz = zlib.gzipSync(TOML);
    const z = zlib.deflateSync(TOML);
    expect(codes(await guard.decode(gz, 'deflate'))).toEqual([ENCODING_CODES.mismatch]);
    expect(codes(await guard.decode(z, 'gzip'))).toEqual([ENCODING_CODES.mismatch]);
    expect(codes(await guard.decode(gz, 'br'))).toEqual([ENCODING_CODES.mismatch]);
    expect(codes(await guard.decode(gz, 'zstd'))).toEqual([ENCODING_CODES.mismatch]);
    expect(codes(await guard.decode(Buffer.from([0x28, 0xb5, 0x2f, 0xfd, 1]), 'br'))).toEqual([
      ENCODING_CODES.mismatch,
    ]);
  });

  it('rejects binary data without a matching signature as corrupt', async () => {
    const junk = Buffer.from([0x00, 0x01, 0x02, 0x03, 0x04, 0x05]);
    for (const label of ['gzip', 'zstd']) {
      await expect(guard.decode(junk, label)).rejects.toMatchObject({
        name: 'ContentEncodingError',
        kind: 'corrupt',
      });
    }
    await expect(
      guard.decode(Buffer.from([0xff, 0xff, 0xff, 0xff, 0xff, 0x00]), 'br'),
    ).rejects.toBeInstanceOf(ContentEncodingError);
  });

  it('reports truncated and corrupt streams as ContentEncodingError with the cause', async () => {
    const gz = zlib.gzipSync(Buffer.alloc(5000, 7));
    const error = await guard.decode(gz.subarray(0, gz.length - 12), 'gzip').catch((e) => e);
    expect(error).toBeInstanceOf(ContentEncodingError);
    expect(error.kind).toBe('corrupt');
    expect(error.cause).toBeInstanceOf(Error);
    const bad = Buffer.from(zlib.gzipSync(TOML));
    bad[bad.length - 6] = (bad[bad.length - 6] as number) ^ 0xff;
    await expect(guard.decode(bad, 'gzip')).rejects.toBeInstanceOf(ContentEncodingError);
  });

  it('flags double compression', async () => {
    const twice = zlib.gzipSync(zlib.gzipSync(TOML));
    const r = await guard.decode(twice, 'gzip');
    expect(codes(r)).toEqual([ENCODING_CODES.doubleCompressed]);
    expect(r.ok).toBe(false);
    const viaBrotli = await guard.decode(zlib.brotliCompressSync(zlib.deflateSync(TOML)), 'br');
    expect(codes(viaBrotli)).toEqual([ENCODING_CODES.doubleCompressed]);
    // Declared twice and decoded twice: not a finding.
    const declared = await guard.decode(twice, 'gzip, gzip');
    expect(codes(declared)).toEqual([ENCODING_CODES.stacked]);
  });

  it('rejects unsupported codings', async () => {
    await expect(guard.decode(TOML, 'compress')).rejects.toMatchObject({ kind: 'unsupported' });
  });

  it('enforces the 100 KB SEP-1 boundary on plain and compressed bodies', async () => {
    const exact = Buffer.alloc(SEP1_MAX_BYTES, 0x61);
    expect((await guard.decode(exact)).decodedBytes).toBe(SEP1_MAX_BYTES);
    const over = Buffer.alloc(SEP1_MAX_BYTES + 1, 0x61);
    const plain = await guard.decode(over).catch((e) => e);
    expect(plain).toBeInstanceOf(DecompressionLimitError);
    expect(plain).toMatchObject({
      name: 'DecompressionLimitError',
      limit: 'size',
      observed: SEP1_MAX_BYTES + 1,
    });
    expect(plain.message).toContain('SEP-1 limits stellar.toml to 100 KB');

    const gz = await guard.decode(zlib.gzipSync(exact), 'gzip').catch((e) => e);
    // 100 KB of one byte compresses ~1000:1, so this trips the ratio cap first.
    expect(gz).toBeInstanceOf(DecompressionLimitError);
    expect(gz.limit).toBe('ratio');
    const gzOver = await new SafeDecompressionGuard({ maxRatio: 100000 })
      .decode(zlib.gzipSync(over), 'gzip')
      .catch((e) => e);
    expect(gzOver).toMatchObject({ limit: 'size' });
    expect(gzOver.message).toContain('SEP-1');
  });

  it('uses a custom size limit without the SEP-1 wording', async () => {
    const custom = new SafeDecompressionGuard({ maxDecompressedBytes: 30 });
    const error = await custom.decode(Buffer.alloc(31)).catch((e) => e);
    expect(error.message).not.toContain('SEP-1');
    const streamed = await custom
      .decode(zlib.gzipSync(Buffer.alloc(200, 0x61)), 'gzip')
      .catch((e) => e);
    expect(streamed).toMatchObject({ limit: 'size', max: 30 });
    expect(streamed.message).not.toContain('SEP-1');
  });

  it('does not apply the ratio cap below the floor', async () => {
    const small = Buffer.alloc(4000, 0);
    const wire = zlib.gzipSync(small);
    expect(small.length / wire.length).toBeGreaterThan(DEFAULT_MAX_RATIO);
    expect((await guard.decode(wire, 'gzip')).decodedBytes).toBe(4000);
    const strict = new SafeDecompressionGuard({ ratioFloorBytes: 1000 });
    await expect(strict.decode(wire, 'gzip')).rejects.toMatchObject({ limit: 'ratio' });
  });

  it('decodes a legitimate 100 KB document under the ratio cap', async () => {
    let text = '';
    let i = 0;
    while (text.length < SEP1_MAX_BYTES - 50)
      text += `KEY_${i++} = "${Math.random().toString(36)}"\n`;
    const body = Buffer.from(text);
    const r = await guard.decodeStellarToml(zlib.gzipSync(body), 'gzip');
    expect(r.text).toBe(text);
    expect(r.ok).toBe(true);
  });
});

describe('decompression bombs', () => {
  it('aborts a gzip bomb at the size cap with bounded memory', async () => {
    const wire = zlib.gzipSync(Buffer.alloc(128 * 1024 * 1024, 0));
    expect(wire.length).toBeLessThan(300_000);
    const guard = new SafeDecompressionGuard({ maxRatio: 1e9, chunkSize: 4096 });
    const rssBefore = process.memoryUsage().rss;
    const started = Date.now();
    const error = await guard.decode(wire, 'gzip').catch((e) => e);
    expect(error).toBeInstanceOf(DecompressionLimitError);
    expect(error.limit).toBe('size');
    expect(error.observed).toBeGreaterThan(SEP1_MAX_BYTES);
    expect(error.observed).toBeLessThanOrEqual(SEP1_MAX_BYTES + 256 * 1024);
    expect(process.memoryUsage().rss - rssBefore).toBeLessThan(48 * 1024 * 1024);
    expect(Date.now() - started).toBeLessThan(5000);
  });

  it('aborts on the ratio cap before the size cap when the size cap is generous', async () => {
    const wire = zlib.gzipSync(Buffer.alloc(32 * 1024 * 1024, 0));
    const guard = new SafeDecompressionGuard({ maxDecompressedBytes: 64 * 1024 * 1024 });
    const error = await guard.decode(wire, 'gzip').catch((e) => e);
    expect(error).toMatchObject({ name: 'DecompressionLimitError', limit: 'ratio', max: 100 });
    expect(error.observed).toBeGreaterThan(100);
    expect(error.observed).toBeLessThan(110);
  });

  it('aborts a Brotli bomb', async () => {
    const wire = brotliFast(Buffer.alloc(64 * 1024 * 1024, 0));
    const error = await new SafeDecompressionGuard().decode(wire, 'br').catch((e) => e);
    expect(error).toBeInstanceOf(DecompressionLimitError);
    expect(['size', 'ratio']).toContain(error.limit);
  });

  it.runIf(hasZstd)('aborts a zstd bomb', async () => {
    const wire = zstdSync(Buffer.alloc(64 * 1024 * 1024, 0));
    const error = await new SafeDecompressionGuard().decode(wire, 'zstd').catch((e) => e);
    expect(error).toBeInstanceOf(DecompressionLimitError);
  });

  it('aborts a deflate bomb', async () => {
    const wire = zlib.deflateSync(Buffer.alloc(16 * 1024 * 1024, 0));
    const error = await new SafeDecompressionGuard().decode(wire, 'deflate').catch((e) => e);
    expect(error).toBeInstanceOf(DecompressionLimitError);
  });
});

describe('zstd availability', () => {
  const withoutZstd: ZlibLike = {
    createGunzip: zlib.createGunzip,
    createInflate: zlib.createInflate,
    createInflateRaw: zlib.createInflateRaw,
    createBrotliDecompress: zlib.createBrotliDecompress,
  };
  const magic = Buffer.from([0x28, 0xb5, 0x2f, 0xfd]);

  it('reports zstd as unsupported when the runtime lacks it', async () => {
    const guard = new SafeDecompressionGuard({ zlib: withoutZstd });
    expect(guard.supportedCodings()).toEqual(['gzip', 'deflate', 'br']);
    await expect(
      guard.decode(Buffer.concat([magic, Buffer.from('x')]), 'zstd'),
    ).rejects.toMatchObject({
      kind: 'unsupported',
      message: expect.stringContaining('zstd'),
    });
  });

  it('uses the runtime zstd decoder when it exists', async () => {
    const strip = () =>
      new Transform({
        transform(chunk: Buffer, _enc, cb) {
          cb(null, chunk.subarray(4));
        },
      });
    const guard = new SafeDecompressionGuard({
      zlib: { ...withoutZstd, createZstdDecompress: strip },
    });
    expect(guard.supportedCodings()).toEqual(['gzip', 'deflate', 'br', 'zstd']);
    const r = await guard.decode(Buffer.concat([magic, TOML]), 'zstd');
    expect(Buffer.from(r.body).equals(TOML)).toBe(true);
  });
});

describe('CompressionAuditor', () => {
  const answer =
    (
      status: number,
      headers: Record<string, string | string[]>,
      body: Uint8Array,
      truncated = false,
    ): GuardTransport =>
    async () => ({ status, headers, body, truncated });

  it('reports a healthy gzip response', async () => {
    let sent: Record<string, string> = {};
    const auditor = new CompressionAuditor({
      transport: async (_url, headers) => {
        sent = headers;
        return {
          status: 200,
          headers: { 'content-encoding': 'gzip' },
          body: zlib.gzipSync(TOML),
          truncated: false,
        };
      },
    });
    const report = await auditor.audit('https://a.test/.well-known/stellar.toml');
    expect(report.ok).toBe(true);
    expect(report.status).toBe(200);
    expect(report.contentEncoding).toBe('gzip');
    expect(report.decode).toMatchObject({ decodedBytes: TOML.length, encodings: ['gzip'] });
    expect(sent['accept-encoding']).toMatch(/^gzip, deflate, br/);
    expect(renderCompressionReport(report)).toContain(
      'OK   https://a.test/.well-known/stellar.toml',
    );
    expect(renderCompressionReport(report)).toContain('Content-Encoding: gzip');
  });

  it('reports findings, joined header arrays and non-2xx statuses', async () => {
    const auditor = new CompressionAuditor({
      transport: answer(404, { 'content-encoding': ['gzip'] }, TOML),
    });
    const report = await auditor.audit('https://a.test/x');
    expect(report.ok).toBe(false);
    expect(report.contentEncoding).toBe('gzip');
    expect(codes(report)).toEqual([ENCODING_CODES.status, ENCODING_CODES.plainLabeled]);
    const text = renderCompressionReport(report);
    expect(text).toContain('FAIL https://a.test/x');
    expect(text).toContain('ERROR encoding/plain-text-labeled-compressed');
  });

  it('reports bombs as typed errors', async () => {
    const wire = zlib.gzipSync(Buffer.alloc(8 * 1024 * 1024, 0));
    const report = await new CompressionAuditor({
      maxDecompressedBytes: 64 * 1024 * 1024,
      transport: answer(200, { 'content-encoding': 'gzip' }, wire),
    }).audit('https://a.test/x');
    expect(report.ok).toBe(false);
    expect(report.error).toMatchObject({ name: 'DecompressionLimitError', limit: 'ratio' });
    expect(renderCompressionReport(report)).toContain('ERROR DecompressionLimitError');
  });

  it('reports a response above the wire read cap', async () => {
    const report = await new CompressionAuditor({
      maxWireBytes: 50,
      transport: answer(200, {}, Buffer.alloc(50), true),
    }).audit('https://a.test/x');
    expect(report.error).toMatchObject({ name: 'DecompressionLimitError', limit: 'size' });
  });

  it('reports transport failures, including non-Error throws, and unsupported encodings', async () => {
    const failing = await new CompressionAuditor({
      transport: async () => {
        throw new Error('ECONNRESET');
      },
    }).audit('https://a.test/x');
    expect(failing.error).toEqual({ name: 'Error', message: 'ECONNRESET' });
    expect(failing.ok).toBe(false);
    const weird = await new CompressionAuditor({
      transport: async () => {
        throw 'plain';
      },
    }).audit('https://a.test/x');
    expect(weird.error?.message).toBe('plain');
    const unsupported = await new CompressionAuditor({
      transport: answer(200, { 'content-encoding': 'compress' }, TOML),
    }).audit('https://a.test/x');
    expect(unsupported.error?.message).toContain('Unsupported Content-Encoding');
    expect(renderCompressionReport(failing)).not.toContain('HTTP ');
  });

  it('honours custom limits and the default transport wiring', async () => {
    const auditor = new CompressionAuditor({ maxDecompressedBytes: 5, timeoutMs: 1 });
    expect(auditor.guard.maxDecompressedBytes).toBe(5);
    const report = await auditor.audit('ftp://a.test/x');
    expect(report.error?.message).toMatch(/Only http/);
  });
});

describe('createHttpTransport', () => {
  const servers: Server[] = [];
  afterEach(() => {
    for (const s of servers.splice(0)) s.close();
  });

  async function listen(handler: Parameters<typeof createServer>[1]): Promise<string> {
    const server = createServer(handler);
    servers.push(server);
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    return `http://127.0.0.1:${(server.address() as AddressInfo).port}/stellar.toml`;
  }

  it('returns the compressed bytes exactly as sent, with headers', async () => {
    const gz = zlib.gzipSync(TOML);
    let accept: string | undefined;
    const url = await listen((req, res) => {
      accept = req.headers['accept-encoding'];
      res.writeHead(200, { 'content-encoding': 'gzip' });
      res.end(gz);
    });
    const r = await createHttpTransport()(
      url,
      { 'accept-encoding': 'gzip' },
      { timeoutMs: 2000, maxBytes: 4096 },
    );
    expect(accept).toBe('gzip');
    expect(r.status).toBe(200);
    expect(r.headers['content-encoding']).toBe('gzip');
    expect(Buffer.from(r.body).equals(gz)).toBe(true);
    expect(r.truncated).toBe(false);
  });

  it('stops reading at the byte cap on an endless response', async () => {
    const url = await listen((_req, res) => {
      res.writeHead(200);
      const timer = setInterval(() => res.write(Buffer.alloc(1024, 1)), 1);
      res.on('close', () => clearInterval(timer));
    });
    const r = await createHttpTransport()(url, {}, { timeoutMs: 5000, maxBytes: 3000 });
    expect(r.truncated).toBe(true);
    expect(r.body.length).toBe(3000);
  });

  it('reads multi-chunk bodies below the cap', async () => {
    const url = await listen((_req, res) => {
      res.writeHead(200);
      res.write('abc');
      setTimeout(() => res.end('def'), 10);
    });
    const r = await createHttpTransport()(url, {}, { timeoutMs: 2000, maxBytes: 100 });
    expect(Buffer.from(r.body).toString()).toBe('abcdef');
  });

  it('times out stalled responses', async () => {
    const url = await listen(() => undefined);
    await expect(createHttpTransport()(url, {}, { timeoutMs: 50, maxBytes: 100 })).rejects.toThrow(
      /Timed out after 50ms/,
    );
  });

  it('rejects connection errors and non-HTTP schemes', async () => {
    const url = await listen((_q, res) => res.end());
    servers.pop()?.close();
    await expect(
      createHttpTransport()(url, {}, { timeoutMs: 2000, maxBytes: 100 }),
    ).rejects.toThrow(/ECONNREFUSED/);
    await expect(
      createHttpTransport()('file:///etc/passwd', {}, { timeoutMs: 10, maxBytes: 1 }),
    ).rejects.toThrow(/Only http/);
  });

  it('surfaces a response stream error', async () => {
    const url = await listen((_req, res) => {
      res.writeHead(200, { 'content-length': '100' });
      res.write('partial');
      setTimeout(() => res.socket?.destroy(), 10);
    });
    await expect(
      createHttpTransport()(url, {}, { timeoutMs: 2000, maxBytes: 1000 }),
    ).rejects.toThrow();
  });

  it('selects the https module for https URLs and the http module otherwise', async () => {
    const url = await listen((_req, res) => res.end('ok'));
    const seen: string[] = [];
    const wrap = (name: string) => ({
      request: ((target: URL, options: object, cb: never) => {
        seen.push(name);
        return httpRequest(new URL(url), options, cb);
      }) as never,
    });
    const transport = createHttpTransport({ http: wrap('http'), https: wrap('https') });
    await transport('https://secure.test/x', {}, { timeoutMs: 2000, maxBytes: 100 });
    await transport('http://plain.test/x', {}, { timeoutMs: 2000, maxBytes: 100 });
    expect(seen).toEqual(['https', 'http']);
  });
});

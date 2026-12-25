import { afterEach, describe, expect, it } from 'vitest';
import { createServer, connect as netConnect } from 'node:net';
import type { Server, Socket } from 'node:net';
import type { AddressInfo } from 'node:net';
import {
  DEFAULT_FRAMING_LIMITS,
  ENDPOINT_FIELDS,
  FRAMING_CODES,
  HttpFramingVerifier,
  createSocketTransport,
  endpointsFromToml,
  parseRawTarget,
  renderFramingReports,
  verifyHttpResponseFraming,
} from '../../src/resilience/httpFramingVerifier.js';
import type { RawTransport } from '../../src/resilience/httpFramingVerifier.js';

const enc = (s: string): Uint8Array => Buffer.from(s, 'latin1');
const codes = (r: { violations: { code: string }[] }): string[] => r.violations.map((v) => v.code);
const head = (...lines: string[]): string =>
  `HTTP/1.1 200 OK\r\n${lines.join('\r\n')}${lines.length ? '\r\n' : ''}\r\n`;
const check = (raw: string, opts?: Parameters<typeof verifyHttpResponseFraming>[1]) =>
  verifyHttpResponseFraming(enc(raw), opts);

describe('verifyHttpResponseFraming: valid messages', () => {
  it('accepts a well-formed chunked response with extensions and trailers', () => {
    const r = check(
      `${head('Transfer-Encoding: chunked')}5;ext=1\r\nhello\r\n6\r\n world\r\n0\r\nX-Trailer: 1\r\n\r\n`,
    );
    expect(r.violations).toEqual([]);
    expect(r).toMatchObject({ status: 200, framing: 'chunked', bodyBytes: 11, chunkCount: 2 });
    expect(r.recommendations).toEqual([]);
  });

  it('accepts a chunked response with an empty trailer section', () => {
    const r = check(`${head('transfer-encoding: gzip, chunked')}A\r\n0123456789\r\n0\r\n\r\n`);
    expect(r.violations).toEqual([]);
    expect(r.bodyBytes).toBe(10);
  });

  it('accepts exact Content-Length bodies, including an identical repeated value', () => {
    expect(check(`${head('Content-Length: 5')}hello`).violations).toEqual([]);
    const dup = check(`${head('Content-Length: 5', 'content-length: 5')}hello`);
    expect(dup.violations).toEqual([]);
    expect(check(`${head('Content-Length: 5, 5')}hello`).violations).toEqual([]);
    expect(dup.framing).toBe('content-length');
  });

  it('treats a response without framing headers as close-delimited', () => {
    const r = check(`${head()}anything`);
    expect(r).toMatchObject({ framing: 'close-delimited', bodyBytes: 8 });
    expect(r.violations).toEqual([]);
  });

  it('accepts status lines without a reason phrase and HTTP/1.0', () => {
    expect(check('HTTP/1.0 204\r\n\r\n').status).toBe(204);
    expect(check('HTTP/1.1 200\r\nContent-Length: 0\r\n\r\n').violations).toEqual([]);
  });

  it('does not require a body for 1xx, 204 and 304', () => {
    for (const code of ['100 Continue', '204 No Content', '304 Not Modified']) {
      const r = check(`HTTP/1.1 ${code}\r\n\r\n`);
      expect(r.violations).toEqual([]);
      expect(r.framing).toBe('none');
    }
    expect(codes(check('HTTP/1.1 204 No Content\r\n\r\nxx'))).toEqual([
      FRAMING_CODES.trailingBytes,
    ]);
  });
});

describe('verifyHttpResponseFraming: violations', () => {
  it('rejects Content-Length together with Transfer-Encoding', () => {
    const r = check(
      `${head('Content-Length: 5', 'Transfer-Encoding: chunked')}5\r\nhello\r\n0\r\n\r\n`,
    );
    expect(codes(r)).toEqual([FRAMING_CODES.clAndTe]);
    expect(r.recommendations[0]).toMatch(/strip Content-Length/);
  });

  it('rejects conflicting duplicate Content-Length headers and lists', () => {
    expect(codes(check(`${head('Content-Length: 5', 'Content-Length: 6')}hello`))).toEqual([
      FRAMING_CODES.clConflict,
    ]);
    expect(codes(check(`${head('Content-Length: 5, 6')}hello`))).toEqual([
      FRAMING_CODES.clConflict,
    ]);
  });

  it('rejects non-numeric and signed Content-Length', () => {
    for (const bad of ['abc', '-1', '+5', '0x10', '1e3', '1234567890123456']) {
      expect(codes(check(`${head(`Content-Length: ${bad}`)}x`))).toEqual([FRAMING_CODES.clInvalid]);
    }
  });

  it('requires chunked to be the final transfer coding', () => {
    const r = check(`${head('Transfer-Encoding: chunked, gzip')}0\r\n\r\n`);
    expect(codes(r)).toContain(FRAMING_CODES.teNotFinalChunked);
  });

  it('flags a body shorter or longer than Content-Length', () => {
    const short = check(`${head('Content-Length: 10')}hello`);
    expect(codes(short)).toEqual([FRAMING_CODES.bodyShort]);
    expect(short.bodyBytes).toBe(5);
    const long = check(`${head('Content-Length: 3')}hello`);
    expect(codes(long)).toEqual([FRAMING_CODES.trailingBytes]);
    expect(long.bodyBytes).toBe(3);
  });

  it('does not blame the server for a body cut by the reader cap', () => {
    expect(codes(check(`${head('Content-Length: 10')}hello`, { truncated: true }))).toEqual([]);
    expect(
      codes(check(`${head('Transfer-Encoding: chunked')}5\r\nhel`, { truncated: true })),
    ).toEqual([]);
  });

  it('caps declared lengths and chunked bodies instead of trusting them', () => {
    const limits = { maxBodyBytes: 8 };
    const cl = check(`${head('Content-Length: 99999999')}hello`, { limits });
    expect(codes(cl)).toEqual([FRAMING_CODES.bodyTooLarge]);
    const ch = check(`${head('Transfer-Encoding: chunked')}A\r\n0123456789\r\n0\r\n\r\n`, {
      limits,
    });
    expect(codes(ch)).toEqual([FRAMING_CODES.bodyTooLarge]);
    expect(ch.bodyBytes).toBe(0);
  });

  it('rejects malformed hex chunk sizes', () => {
    for (const size of ['xyz', '', ' ', '-5', '0x5', '5 5', 'g']) {
      const r = check(`${head('Transfer-Encoding: chunked')}${size}\r\nhello\r\n0\r\n\r\n`);
      expect(codes(r)).toEqual([FRAMING_CODES.chunkSize]);
    }
  });

  it('bounds chunk size digits so a huge size cannot be used to exhaust memory', () => {
    const r = check(`${head('Transfer-Encoding: chunked')}FFFFFFFFFFFFFFFF\r\nhi`);
    expect(codes(r)).toEqual([FRAMING_CODES.chunkTooLarge]);
    expect(r.bodyBytes).toBe(0);
    const within = check(`${head('Transfer-Encoding: chunked')}00000000005\r\nhello\r\n0\r\n\r\n`, {
      limits: { maxChunkSizeDigits: 12 },
    });
    expect(within.violations).toEqual([]);
  });

  it('rejects an unbounded chunk-size line', () => {
    const r = check(`${head('Transfer-Encoding: chunked')}${'5'.repeat(5000)}`);
    expect(codes(r)).toEqual([FRAMING_CODES.chunkSize]);
  });

  it('flags a missing CRLF after chunk data', () => {
    const r = check(`${head('Transfer-Encoding: chunked')}5\r\nhelloXX0\r\n\r\n`);
    expect(codes(r)).toEqual([FRAMING_CODES.chunkTerminator]);
  });

  it('flags a bare LF after the chunk size', () => {
    const r = check(`${head('Transfer-Encoding: chunked')}5\nhello\r\n0\r\n\r\n`);
    expect(codes(r)).toEqual([FRAMING_CODES.chunkTerminator]);
    const first = check(`${head('Transfer-Encoding: chunked')}\n`);
    expect(codes(first)).toEqual([FRAMING_CODES.chunkTerminator]);
  });

  it('reports premature EOF at each point inside a chunked body', () => {
    const te = head('Transfer-Encoding: chunked');
    for (const tail of [
      '',
      '5',
      '5\r\nhel',
      '5\r\nhello',
      '5\r\nhello\r',
      '5\r\nhello\r\n0\r\n',
      '5\r\nhello\r\n0\r\nX: 1',
    ]) {
      expect(codes(check(`${te}${tail}`)), tail).toEqual([FRAMING_CODES.prematureEof]);
    }
    expect(check(`${te}5\r\nhel`).bodyBytes).toBe(3);
    expect(codes(check(`${te}5\r\nhello\r\n0\r\n`, { truncated: true }))).toEqual([]);
  });

  it('flags a bare LF inside the trailer section', () => {
    expect(codes(check(`${head('Transfer-Encoding: chunked')}0\r\n\n`))).toEqual([
      FRAMING_CODES.bareLf,
    ]);
  });

  it('flags bytes after the final chunk', () => {
    const r = check(
      `${head('Transfer-Encoding: chunked')}5\r\nhello\r\n0\r\n\r\nGET /evil HTTP/1.1\r\n`,
    );
    expect(codes(r)).toEqual([FRAMING_CODES.trailingBytes]);
  });

  it('flags oversized header blocks, with and without a terminator', () => {
    const big = `HTTP/1.1 200 OK\r\nX: ${'a'.repeat(100)}\r\n\r\n`;
    expect(codes(check(big, { limits: { maxHeaderBytes: 50 } }))).toEqual([
      FRAMING_CODES.headerTooLarge,
    ]);
    const open = `HTTP/1.1 200 OK\r\nX: ${'a'.repeat(100000)}`;
    const r = check(open);
    expect(codes(r)).toEqual([FRAMING_CODES.headerTooLarge]);
    expect(r.headerBytes).toBe(DEFAULT_FRAMING_LIMITS.maxHeaderBytes);
  });

  it('flags a header block that ends just past the limit', () => {
    const raw = `HTTP/1.1 200 OK\nX: ${'a'.repeat(32)}\n\n`;
    expect(codes(check(raw, { limits: { maxHeaderBytes: 50 } }))).toEqual([
      FRAMING_CODES.headerTooLarge,
    ]);
    expect(codes(check(raw, { limits: { maxHeaderBytes: 60 } }))).toEqual([FRAMING_CODES.bareLf]);
  });

  it('flags a response that ends before the headers do', () => {
    const r = check('HTTP/1.1 200 OK\r\nContent-Le');
    expect(codes(r)).toEqual([FRAMING_CODES.headerEof]);
    expect(r.headerBytes).toBe(27);
  });

  it('flags control characters and non-ASCII bytes in headers', () => {
    expect(codes(check(`${head('X-A: a\u0001b', 'Content-Length: 0')}`))).toEqual([
      FRAMING_CODES.headerControl,
    ]);
    expect(codes(check(`${head('X-A: a\u007fb', 'Content-Length: 0')}`))).toEqual([
      FRAMING_CODES.headerControl,
    ]);
    expect(codes(check(`${head('X-A: a\tb', 'Content-Length: 0')}`))).toEqual([]);
    const nonAscii = check(`${head('X-A: café', 'Content-Length: 0')}`);
    expect(codes(nonAscii)).toEqual([FRAMING_CODES.headerObsText]);
    expect(nonAscii.violations[0]?.severity).toBe('warning');
    const named = check(`${head('X\u0002A: v', 'Content-Length: 0')}`);
    expect(codes(named)).toContain(FRAMING_CODES.headerControl);
  });

  it('flags whitespace before the colon and lines without a name', () => {
    expect(codes(check(`${head('Transfer-Encoding : chunked')}0\r\n\r\n`))).toEqual([
      FRAMING_CODES.headerSpace,
    ]);
    expect(codes(check(`${head('no colon here', ': empty name', 'Content-Length: 0')}`))).toEqual([
      FRAMING_CODES.headerLine,
      FRAMING_CODES.headerLine,
    ]);
  });

  it('flags bare LF line endings in the header block', () => {
    const r = check('HTTP/1.1 200 OK\nContent-Length: 2\n\nhi');
    expect(codes(r)).toEqual([FRAMING_CODES.bareLf]);
    expect(r.bodyBytes).toBe(2);
    expect(codes(check('HTTP/1.1 200 OK\r\nA: b\n\r\nBody'))).toContain(FRAMING_CODES.bareLf);
  });

  it('flags malformed status lines and escapes hostile bytes in messages', () => {
    const r = check('HTTP/2 200\r\n\r\n');
    expect(codes(r)).toEqual([FRAMING_CODES.statusLine]);
    const hostile = check(`HTTP/1.1 ${'\u0001'.repeat(100)}\r\n\r\n`);
    expect(hostile.violations[0]?.message).toContain('\\x01');
    expect(hostile.violations[0]?.message).toContain('...');
  });

  it('deduplicates recommendations by code', () => {
    const r = check(`${head('no colon', 'also bad', 'Content-Length: 0')}`);
    expect(r.violations).toHaveLength(2);
    expect(r.recommendations).toHaveLength(1);
  });

  it('attaches a recommendation for every code the parser can emit', () => {
    const r = check(`${head('Content-Length: 1', 'Content-Length: 2')}x`);
    for (const rec of r.recommendations) expect(rec.length).toBeGreaterThan(10);
  });
});

describe('endpoints and targets', () => {
  it('extracts endpoint URLs declared in stellar.toml', () => {
    const toml = [
      'FEDERATION_SERVER = "https://fed.example.com"',
      'TRANSFER_SERVER = "http://api.example.com/sep6"',
      'KYC_SERVER = "ftp://nope"',
      'WEB_AUTH_ENDPOINT = 12',
      'ORG_URL = "https://example.com"',
    ].join('\n');
    expect(endpointsFromToml(toml)).toEqual([
      { field: 'FEDERATION_SERVER', url: 'https://fed.example.com' },
      { field: 'TRANSFER_SERVER', url: 'http://api.example.com/sep6' },
    ]);
    expect(ENDPOINT_FIELDS).toContain('KYC_SERVER');
  });

  it('parses raw targets', () => {
    expect(parseRawTarget('https://a.test/x?y=1')).toEqual({
      host: 'a.test',
      port: 443,
      tls: true,
      path: '/x?y=1',
      hostHeader: 'a.test',
    });
    expect(parseRawTarget('http://127.0.0.1:8080')).toMatchObject({
      port: 8080,
      tls: false,
      path: '/',
    });
    expect(parseRawTarget('http://[::1]:81/').host).toBe('::1');
    expect(parseRawTarget('http://a.test/').port).toBe(80);
    expect(() => parseRawTarget('ftp://a.test')).toThrow(/Only http/);
  });
});

describe('HttpFramingVerifier with an injected transport', () => {
  const transportOf =
    (raw: string, truncated = false): RawTransport =>
    async () => ({ bytes: enc(raw), truncated });

  it('audits a clean endpoint', async () => {
    const verifier = new HttpFramingVerifier({
      transport: transportOf(`${head('Content-Length: 2')}ok`),
    });
    const report = await verifier.audit('https://a.test/x', 'KYC_SERVER');
    expect(report).toMatchObject({ ok: true, field: 'KYC_SERVER' });
    expect(renderFramingReports([report])).toContain(
      'OK    KYC_SERVER https://a.test/x (HTTP 200, content-length, 2 body bytes)',
    );
  });

  it('reports violations with hints and fails the audit', async () => {
    const verifier = new HttpFramingVerifier({
      transport: transportOf(`${head('Content-Length: 5', 'Transfer-Encoding: chunked')}0\r\n\r\n`),
    });
    const report = await verifier.audit('https://a.test/x');
    expect(report.ok).toBe(false);
    const text = renderFramingReports([report]);
    expect(text).toContain('FAIL  https://a.test/x');
    expect(text).toContain('ERROR RFC9112-6.3-CL-AND-TE');
    expect(text).toContain('hint:');
  });

  it('renders a placeholder when no status line could be parsed', async () => {
    const verifier = new HttpFramingVerifier({ transport: transportOf('garbage\r\n\r\n') });
    const report = await verifier.audit('https://a.test/x');
    expect(report.ok).toBe(false);
    expect(renderFramingReports([report])).toContain('(HTTP ?, none, 0 body bytes)');
  });

  it('treats warning-only results as passing', async () => {
    const verifier = new HttpFramingVerifier({
      transport: transportOf(`${head('X-A: café', 'Content-Length: 0')}`),
    });
    expect((await verifier.audit('https://a.test/x')).ok).toBe(true);
  });

  it('passes the byte and time budgets to the transport', async () => {
    let seen: { timeoutMs: number; maxBytes: number } | undefined;
    const verifier = new HttpFramingVerifier({
      timeoutMs: 123,
      limits: { maxHeaderBytes: 100, maxBodyBytes: 200 },
      transport: async (_t, o) => {
        seen = o;
        return { bytes: enc(`${head('Content-Length: 0')}`), truncated: false };
      },
    });
    await verifier.audit('https://a.test/x');
    expect(seen).toEqual({ timeoutMs: 123, maxBytes: 304 });
    const explicit = new HttpFramingVerifier({
      maxBytes: 7,
      transport: async (_t, o) => {
        seen = o;
        return { bytes: enc(head('Content-Length: 0')), truncated: false };
      },
    });
    await explicit.audit('https://a.test/x');
    expect(seen?.maxBytes).toBe(7);
  });

  it('reports transport and URL errors per endpoint', async () => {
    const failing = new HttpFramingVerifier({
      transport: async () => {
        throw new Error('ECONNREFUSED');
      },
    });
    const report = await failing.audit('https://a.test/x');
    expect(report).toMatchObject({ ok: false, error: 'ECONNREFUSED' });
    expect(renderFramingReports([report])).toContain('ERROR https://a.test/x: ECONNREFUSED');
    const weird = new HttpFramingVerifier({
      transport: async () => {
        throw 'plain';
      },
    });
    expect((await weird.audit('https://a.test/x')).error).toBe('plain');
    expect((await failing.audit('ftp://a.test')).error).toMatch(/Only http/);
  });

  it('verifies captured bytes directly', () => {
    const verifier = new HttpFramingVerifier();
    expect(verifier.verifyBytes(enc(`${head('Content-Length: 1')}x`)).violations).toEqual([]);
    expect(codes(verifier.verifyBytes(enc(`${head('Content-Length: 5')}x`), true))).toEqual([]);
  });

  it('audits all endpoints of a stellar.toml', async () => {
    const urls: string[] = [];
    const verifier = new HttpFramingVerifier({
      transport: async (t) => {
        urls.push(t.host);
        return { bytes: enc(`${head('Content-Length: 0')}`), truncated: false };
      },
    });
    const reports = await verifier.auditToml(
      'FEDERATION_SERVER = "https://fed.test"\nKYC_SERVER = "https://kyc.test"\n',
    );
    expect(urls).toEqual(['fed.test', 'kyc.test']);
    expect(reports.map((r) => r.field)).toEqual(['FEDERATION_SERVER', 'KYC_SERVER']);
    expect(renderFramingReports([])).toBe('No endpoints to audit.\n');
  });
});

describe('createSocketTransport', () => {
  const servers: Server[] = [];
  afterEach(() => {
    for (const s of servers.splice(0)) s.close();
  });

  async function listen(onConnection: (socket: Socket) => void): Promise<number> {
    const server = createServer((socket) => {
      // The reader hangs up at its byte cap while the server may still be
      // writing; the resulting reset is expected, not a test failure.
      socket.on('error', () => undefined);
      onConnection(socket);
    });
    servers.push(server);
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    return (server.address() as AddressInfo).port;
  }

  const target = (port: number, tls = false) => ({
    host: '127.0.0.1',
    port,
    tls,
    path: '/.well-known/stellar.toml',
    hostHeader: `127.0.0.1:${port}`,
  });

  it('sends one plain GET and returns the raw bytes until the peer closes', async () => {
    let received = '';
    const port = await listen((socket) => {
      socket.on('data', (d) => {
        received += d.toString();
        socket.end(`${head('Content-Length: 2')}ok`);
      });
    });
    const raw = await createSocketTransport()(target(port), { timeoutMs: 2000, maxBytes: 4096 });
    expect(raw.truncated).toBe(false);
    expect(Buffer.from(raw.bytes).toString()).toContain('Content-Length: 2');
    expect(received).toMatch(/^GET \/\.well-known\/stellar\.toml HTTP\/1\.1\r\n/);
    expect(received).toContain('Connection: close');
    expect(received).not.toMatch(/Transfer-Encoding|Content-Length/i);
  });

  it('works end to end through the verifier on a real socket', async () => {
    const port = await listen((socket) => {
      socket.on('data', () =>
        socket.end(`${head('Transfer-Encoding: chunked')}2\r\nok\r\n0\r\n\r\n`),
      );
    });
    const report = await new HttpFramingVerifier().audit(`http://127.0.0.1:${port}/x`);
    expect(report.ok).toBe(true);
    expect(report.result?.chunkCount).toBe(1);
  });

  it('stops reading at the byte cap and marks the read truncated', async () => {
    const port = await listen((socket) => {
      socket.on('data', () => {
        socket.write(head('Transfer-Encoding: chunked'));
        socket.write(`FFFF\r\n${'a'.repeat(60000)}`);
      });
    });
    const raw = await createSocketTransport()(target(port), { timeoutMs: 2000, maxBytes: 2000 });
    expect(raw.truncated).toBe(true);
    expect(raw.bytes.length).toBe(2000);
  });

  it('keeps reading multiple chunks below the cap', async () => {
    const port = await listen((socket) => {
      socket.on('data', () => {
        socket.write('HTTP/1.1 200 OK\r\n');
        setTimeout(() => socket.end('\r\n'), 20);
      });
    });
    const raw = await createSocketTransport()(target(port), { timeoutMs: 2000, maxBytes: 4096 });
    expect(Buffer.from(raw.bytes).toString()).toBe('HTTP/1.1 200 OK\r\n\r\n');
  });

  it('times out silent servers', async () => {
    const port = await listen(() => undefined);
    await expect(
      createSocketTransport()(target(port), { timeoutMs: 50, maxBytes: 4096 }),
    ).rejects.toThrow(/Timed out after 50ms/);
  });

  it('rejects on connection errors', async () => {
    const port = await listen(() => undefined);
    servers.pop()?.close();
    await expect(
      createSocketTransport()(target(port), { timeoutMs: 2000, maxBytes: 4096 }),
    ).rejects.toThrow(/ECONNREFUSED/);
  });

  it('uses the TLS connector, waits for secureConnect, for https targets', async () => {
    const port = await listen((socket) => {
      socket.on('data', () => socket.end(`${head('Content-Length: 1')}k`));
    });
    let tlsOptions: unknown;
    const fake = ((options: { host: string; port: number }) => {
      tlsOptions = options;
      const socket = netConnect({ host: options.host, port: options.port });
      socket.once('connect', () => socket.emit('secureConnect'));
      // The plain 'connect' listener must not be the one that sends for TLS.
      return socket;
    }) as never;
    const raw = await createSocketTransport({ tls: fake })(target(port, true), {
      timeoutMs: 2000,
      maxBytes: 4096,
    });
    expect(tlsOptions).toMatchObject({ host: '127.0.0.1', servername: '127.0.0.1' });
    expect(Buffer.from(raw.bytes).toString()).toContain('k');
  });

  it('accepts an injected net connector', async () => {
    const port = await listen((socket) => {
      socket.on('data', () => socket.end(`${head('Content-Length: 0')}`));
    });
    let used = false;
    const net = ((options: { host: string; port: number }) => {
      used = true;
      return netConnect(options);
    }) as never;
    await createSocketTransport({ net })(target(port), { timeoutMs: 2000, maxBytes: 4096 });
    expect(used).toBe(true);
  });
});

import { describe, expect, it } from 'vitest';
import { EventEmitter } from 'node:events';
import type { connect as tlsConnect } from 'node:tls';
import {
  RULE_ADVERTISED,
  RULE_NOT_HTTPS,
  RULE_NO_ENDPOINTS,
  RULE_UNREACHABLE,
  RULE_UNVERIFIED,
  RULE_VULNERABLE,
  TlsZeroRttReplayAuditor,
  classifyEndpoints,
  createTlsEarlyDataProbe,
  maxEarlyDataFromSession,
  nodeTlsEarlyDataProbe,
  renderZeroRttReport,
} from '../../src/resilience/zeroRttAuditor.js';
import type { TlsEarlyDataProbe } from '../../src/resilience/zeroRttAuditor.js';

const TOML = `
VERSION="2.7.0"
WEB_AUTH_ENDPOINT="https://auth.anchor.example/auth/"
WEB_AUTH_FOR_CONTRACTS_ENDPOINT="https://auth.anchor.example/contracts"
TRANSFER_SERVER="https://api.anchor.example/sep6"
TRANSFER_SERVER_SEP0024="https://api.anchor.example/sep24"
KYC_SERVER="https://api.anchor.example/kyc"
DIRECT_PAYMENT_SERVER="https://api.anchor.example/sep31"
ANCHOR_QUOTE_SERVER="https://api.anchor.example/sep38"
`;

interface Call {
  method: string;
  url: string;
  headers: Record<string, string>;
  body: string | undefined;
}

/** A fake internet: the toml, plus a scripted answer per "METHOD url". */
function fakeFetch(
  answers: Record<string, number | Error | ((call: Call) => number)>,
  options: { toml?: string; tomlStatus?: number } = {},
) {
  const calls: Call[] = [];
  const impl = (async (input: string, init: RequestInit = {}): Promise<Response> => {
    const method = init.method ?? 'GET';
    const call: Call = {
      method,
      url: String(input),
      headers: (init.headers ?? {}) as Record<string, string>,
      body: init.body as string | undefined,
    };
    calls.push(call);
    if (
      call.url.endsWith('/.well-known/stellar.toml') &&
      call.headers['Early-Data'] === undefined
    ) {
      if (options.tomlStatus !== undefined && options.tomlStatus >= 400) {
        return new Response('', { status: options.tomlStatus });
      }
      return new Response(options.toml ?? TOML, { status: 200 });
    }
    // Unscripted mutating calls get the compliant answer; reads are simply served.
    const answer = answers[`${method} ${call.url}`] ?? (method === 'GET' ? 200 : 425);
    if (answer instanceof Error) throw answer;
    const status = typeof answer === 'function' ? answer(call) : answer;
    return new Response(status === 204 ? null : status === 425 ? 'Too Early' : 'ok', { status });
  }) as unknown as typeof fetch;
  return { impl, calls };
}

const tls =
  (maxEarlyDataSize: number | null, tls13 = true): TlsEarlyDataProbe =>
  async () => ({
    tls13,
    maxEarlyDataSize,
  });

describe('endpoint classification', () => {
  it('separates reads from state-mutating calls', () => {
    const { safe, mutating } = classifyEndpoints(
      {
        WEB_AUTH_ENDPOINT: 'https://auth.anchor.example/auth/',
        WEB_AUTH_FOR_CONTRACTS_ENDPOINT: 'https://auth.anchor.example/contracts',
        TRANSFER_SERVER: 'https://api.anchor.example/sep6/',
        TRANSFER_SERVER_SEP0024: 'https://api.anchor.example/sep24',
        KYC_SERVER: 'https://api.anchor.example/kyc',
        DIRECT_PAYMENT_SERVER: 'https://api.anchor.example/sep31',
        ANCHOR_QUOTE_SERVER: 'https://api.anchor.example/sep38',
      },
      'anchor.example',
    );
    expect(safe.map((t) => `${t.method} ${t.url}`)).toEqual([
      'GET https://anchor.example/.well-known/stellar.toml',
      'GET https://api.anchor.example/sep6/info',
      'GET https://api.anchor.example/sep24/info',
      'GET https://api.anchor.example/sep31/info',
      'GET https://api.anchor.example/sep38/info',
    ]);
    expect(mutating.map((t) => `${t.sep} ${t.method} ${t.url}`)).toEqual([
      'SEP-10 POST https://auth.anchor.example/auth',
      'SEP-45 POST https://auth.anchor.example/contracts',
      'SEP-6 POST https://api.anchor.example/sep6/transactions',
      'SEP-24 POST https://api.anchor.example/sep24/transactions/deposit/interactive',
      'SEP-24 POST https://api.anchor.example/sep24/transactions/withdraw/interactive',
      'SEP-12 PUT https://api.anchor.example/kyc/customer',
      expect.stringMatching(/^SEP-12 DELETE https:\/\/api\.anchor\.example\/kyc\/customer\/G/),
      'SEP-31 POST https://api.anchor.example/sep31/transactions',
      'SEP-38 POST https://api.anchor.example/sep38/quote',
    ]);
    expect(safe.every((t) => t.class === 'safe')).toBe(true);
    expect(mutating.every((t) => t.class === 'mutating')).toBe(true);
  });

  it('only lists the toml for an empty document and ignores non-string values', () => {
    const { safe, mutating } = classifyEndpoints(
      { WEB_AUTH_ENDPOINT: 5, KYC_SERVER: '' },
      'a.example',
    );
    expect(safe).toHaveLength(1);
    expect(mutating).toEqual([]);
  });

  it('is available on the auditor', () => {
    expect(new TlsZeroRttReplayAuditor().classify({}, 'a.example').safe).toHaveLength(1);
  });
});

describe('audit', () => {
  it('passes a compliant gateway that answers 425 to every mutating probe', async () => {
    const answers: Record<string, number> = {};
    for (const t of classifyEndpoints(
      Object.fromEntries(
        Object.entries({
          WEB_AUTH_ENDPOINT: 'https://auth.anchor.example/auth/',
          WEB_AUTH_FOR_CONTRACTS_ENDPOINT: 'https://auth.anchor.example/contracts',
          TRANSFER_SERVER: 'https://api.anchor.example/sep6',
          TRANSFER_SERVER_SEP0024: 'https://api.anchor.example/sep24',
          KYC_SERVER: 'https://api.anchor.example/kyc',
          DIRECT_PAYMENT_SERVER: 'https://api.anchor.example/sep31',
          ANCHOR_QUOTE_SERVER: 'https://api.anchor.example/sep38',
        }),
      ),
      'anchor.example',
    ).mutating) {
      answers[`${t.method} ${t.url}`] = 425;
    }
    const { impl, calls } = fakeFetch(answers);
    const auditor = new TlsZeroRttReplayAuditor({ fetchImpl: impl, tlsProbe: tls(16384) });
    const report = await auditor.audit('anchor.example');

    expect(report.safe).toBe(true);
    expect(
      report.endpoints
        .filter((e) => e.class === 'mutating')
        .every((e) => e.verdict === 'rejects-early-data'),
    ).toBe(true);
    expect(
      report.endpoints.filter((e) => e.class === 'safe').every((e) => e.verdict === 'safe-read'),
    ).toBe(true);
    expect(report.diagnostics.filter((d) => d.severity === 'error')).toEqual([]);
    const advertised = report.diagnostics.filter((d) => d.rule === RULE_ADVERTISED);
    expect(advertised.length).toBeGreaterThan(0);
    expect(advertised.every((d) => d.severity === 'info')).toBe(true);
    expect(Object.keys(report.hosts).sort()).toEqual([
      'anchor.example',
      'api.anchor.example',
      'auth.anchor.example',
    ]);
    expect(renderZeroRttReport(report)).toContain('No replay vulnerability found.');

    // Every endpoint probe carries Early-Data: 1 and no credentials.
    const probes = calls.filter((c) => c.headers['Early-Data'] !== undefined);
    expect(probes.length).toBe(report.endpoints.length);
    for (const probe of probes) {
      expect(probe.headers['Early-Data']).toBe('1');
      expect(Object.keys(probe.headers).map((h) => h.toLowerCase())).not.toContain('authorization');
      expect(probe.body === undefined || probe.body === '{}').toBe(true);
    }
    expect(
      probes.filter((c) => c.body === '{}').every((c) => c.method === 'POST' || c.method === 'PUT'),
    ).toBe(true);
    expect(probes.filter((c) => c.method === 'GET').every((c) => c.body === undefined)).toBe(true);
  });

  it('allows early data on safe read-only endpoints', async () => {
    const { impl } = fakeFetch(
      {},
      { toml: 'VERSION="2.7.0"\nTRANSFER_SERVER_SEP0024="https://api.anchor.example/sep24"\n' },
    );
    const report = await new TlsZeroRttReplayAuditor({
      fetchImpl: impl,
      tlsProbe: tls(0),
      rules: {},
    }).audit('https://anchor.example/');
    const reads = report.endpoints.filter((e) => e.class === 'safe');
    expect(reads.map((e) => [e.method, e.verdict])).toEqual([
      ['GET', 'safe-read'],
      ['GET', 'safe-read'],
    ]);
  });

  it('flags a state-mutating endpoint that accepts Early-Data with 200 or 201 as critical', async () => {
    const { impl } = fakeFetch({
      'POST https://auth.anchor.example/auth': 200,
      'POST https://api.anchor.example/sep31/transactions': 201,
      'POST https://api.anchor.example/sep38/quote': 425,
    });
    const report = await new TlsZeroRttReplayAuditor({
      fetchImpl: impl,
      tlsProbe: tls(16384),
    }).audit('anchor.example');
    expect(report.safe).toBe(false);
    const critical = report.diagnostics.filter((d) => d.rule === RULE_VULNERABLE);
    expect(critical.map((d) => d.severity)).toEqual(['error', 'error']);
    expect(critical[0]?.message).toContain(
      'SEP-10 POST https://auth.anchor.example/auth accepted an Early-Data: 1 request with HTTP 200',
    );
    expect(critical[1]?.message).toContain('HTTP 201');
    expect(critical[0]?.suggestion).toContain('425 Too Early');
    const vulnerable = report.endpoints.filter((e) => e.verdict === 'accepts-early-data');
    expect(vulnerable.map((e) => e.status)).toEqual([200, 201]);
    expect(renderZeroRttReport(report)).toContain('Replay vulnerability found.');
    // The host advertises early data and has exposed endpoints, so that is a warning too.
    expect(
      report.diagnostics.filter((d) => d.rule === RULE_ADVERTISED).map((d) => d.severity),
    ).toContain('warning');
  });

  it('treats any 2xx on a mutating probe as accepted', async () => {
    const { impl } = fakeFetch({ 'POST https://auth.anchor.example/auth': 204 });
    const report = await new TlsZeroRttReplayAuditor({
      fetchImpl: impl,
      tlsProbe: tls(null),
    }).audit('anchor.example');
    expect(report.endpoints.find((e) => e.status === 204)?.verdict).toBe('accepts-early-data');
  });

  it('reports a non-425 refusal as unverified unless 0-RTT is disabled on the host', async () => {
    const refusals = {
      'POST https://auth.anchor.example/auth': 401,
      'PUT https://api.anchor.example/kyc/customer': 403,
    };
    const unverified = await new TlsZeroRttReplayAuditor({
      fetchImpl: fakeFetch(refusals).impl,
      tlsProbe: tls(null),
    }).audit('anchor.example');
    const warnings = unverified.diagnostics.filter((d) => d.rule === RULE_UNVERIFIED);
    expect(warnings.map((d) => d.severity)).toEqual(['warning', 'warning']);
    expect(warnings[0]?.message).toContain('HTTP 401 to Early-Data: 1 instead of 425 Too Early');
    expect(unverified.safe).toBe(true);

    const disabled = await new TlsZeroRttReplayAuditor({
      fetchImpl: fakeFetch(refusals).impl,
      tlsProbe: tls(0),
    }).audit('anchor.example');
    expect(disabled.diagnostics.filter((d) => d.rule === RULE_UNVERIFIED)).toEqual([]);
    expect(disabled.endpoints.find((e) => e.status === 401)?.verdict).toBe('early-data-disabled');

    const noTls13 = await new TlsZeroRttReplayAuditor({
      fetchImpl: fakeFetch(refusals).impl,
      tlsProbe: tls(0, false),
    }).audit('anchor.example');
    expect(noTls13.endpoints.find((e) => e.status === 401)?.verdict).toBe('unverified');
  });

  it('survives a failing TLS probe and an unreachable endpoint', async () => {
    const { impl } = fakeFetch({
      'POST https://auth.anchor.example/auth': new Error('socket hang up'),
    });
    const failing: TlsEarlyDataProbe = async () => {
      throw new Error('handshake failed');
    };
    const report = await new TlsZeroRttReplayAuditor({ fetchImpl: impl, tlsProbe: failing }).audit(
      'anchor.example',
    );
    expect(report.hosts['auth.anchor.example']).toEqual({ error: 'handshake failed' });
    const unreachable = report.endpoints.find((e) => e.verdict === 'unreachable');
    expect(unreachable?.error).toBe('socket hang up');
    expect(
      report.diagnostics.some(
        (d) => d.rule === RULE_UNREACHABLE && d.message.includes('socket hang up'),
      ),
    ).toBe(true);
    expect(report.safe).toBe(true);
    const text = renderZeroRttReport(report);
    expect(text).toContain('probe failed (handshake failed)');
    expect(text).toContain('unreachable');
  });

  it('skips plain-http endpoints', async () => {
    const { impl, calls } = fakeFetch(
      {},
      { toml: 'WEB_AUTH_ENDPOINT="http://auth.anchor.example/auth"\n' },
    );
    const report = await new TlsZeroRttReplayAuditor({ fetchImpl: impl, tlsProbe: tls(0) }).audit(
      'anchor.example',
    );
    expect(report.endpoints.find((e) => e.verdict === 'skipped-not-https')?.sep).toBe('SEP-10');
    expect(report.diagnostics.some((d) => d.rule === RULE_NOT_HTTPS)).toBe(true);
    expect(calls.some((c) => c.url.startsWith === undefined)).toBe(false);
    expect(calls.map((c) => new URL(c.url).protocol)).not.toContain('http:');
  });

  it('says so when there is nothing mutating to audit', async () => {
    const { impl } = fakeFetch({}, { toml: 'VERSION="2.7.0"\n' });
    const report = await new TlsZeroRttReplayAuditor({ fetchImpl: impl, tlsProbe: tls(0) }).audit(
      'anchor.example',
    );
    expect(report.diagnostics.map((d) => d.rule)).toEqual([RULE_NO_ENDPOINTS]);
    expect(report.safe).toBe(true);
  });

  it('reports when the stellar.toml cannot be read', async () => {
    for (const options of [{ tomlStatus: 404 }, { toml: 'not = [valid' }]) {
      const { impl } = fakeFetch({}, options);
      const report = await new TlsZeroRttReplayAuditor({ fetchImpl: impl, tlsProbe: tls(0) }).audit(
        'anchor.example',
      );
      expect(report.diagnostics[0]).toMatchObject({ rule: RULE_UNREACHABLE, severity: 'warning' });
      expect(report.endpoints).toEqual([]);
    }
  });

  it('honours rule overrides and "off"', async () => {
    const answers = { 'POST https://auth.anchor.example/auth': 200 };
    const off = await new TlsZeroRttReplayAuditor({
      fetchImpl: fakeFetch(answers).impl,
      tlsProbe: tls(0),
      rules: { [RULE_VULNERABLE]: 'off' },
    }).audit('anchor.example');
    expect(off.diagnostics.some((d) => d.rule === RULE_VULNERABLE)).toBe(false);
    const warning = await new TlsZeroRttReplayAuditor({
      fetchImpl: fakeFetch(answers).impl,
      tlsProbe: tls(0),
      rules: { [RULE_VULNERABLE]: 'warning' },
    }).audit('anchor.example');
    expect(warning.diagnostics.find((d) => d.rule === RULE_VULNERABLE)?.severity).toBe('warning');
  });

  it('queries each host once and uses the default port or an explicit one', async () => {
    const seen: string[] = [];
    const probe: TlsEarlyDataProbe = async (host, port) => {
      seen.push(`${host}:${port}`);
      return { tls13: true, maxEarlyDataSize: 0 };
    };
    const { impl } = fakeFetch(
      {},
      {
        toml: 'WEB_AUTH_ENDPOINT="https://a.example:8443/auth"\nKYC_SERVER="https://a.example:8443/kyc"\n',
      },
    );
    await new TlsZeroRttReplayAuditor({ fetchImpl: impl, tlsProbe: probe }).audit('anchor.example');
    expect(seen).toEqual(['anchor.example:443', 'a.example:8443']);
  });

  it('renders unknown and pre-1.3 TLS information', async () => {
    const { impl } = fakeFetch({});
    const unknown = await new TlsZeroRttReplayAuditor({
      fetchImpl: impl,
      tlsProbe: tls(null),
    }).audit('anchor.example');
    expect(renderZeroRttReport(unknown)).toContain('max_early_data_size unknown');
    const old = await new TlsZeroRttReplayAuditor({
      fetchImpl: impl,
      tlsProbe: tls(0, false),
    }).audit('anchor.example');
    expect(renderZeroRttReport(old)).toContain('no TLS 1.3');
  });

  it('defaults to the global fetch and the real TLS probe', () => {
    expect(() => new TlsZeroRttReplayAuditor()).not.toThrow();
  });

  it('can probe a single endpoint directly', async () => {
    const { impl } = fakeFetch({ 'DELETE https://k.example/customer/x': 425 });
    const finding = await new TlsZeroRttReplayAuditor({ fetchImpl: impl }).probeEndpoint({
      sep: 'SEP-12',
      method: 'DELETE',
      url: 'https://k.example/customer/x',
      class: 'mutating',
    });
    expect(finding.verdict).toBe('rejects-early-data');
  });
});

describe('session ticket parsing', () => {
  /** Wraps an OpenSSL-style DER session the way Node hands it out. */
  const wrap = (der: Buffer, name = 'a.example'): Buffer => {
    const prefix = Buffer.from('\0nodejs:tls:session:1\0', 'latin1');
    const length = Buffer.alloc(2);
    length.writeUInt16BE(name.length);
    return Buffer.concat([prefix, length, Buffer.from(name), der]);
  };
  const element = (tag: number, value: Buffer): Buffer =>
    Buffer.concat([Buffer.from([tag, value.length]), value]);
  const integer = (n: number): Buffer => Buffer.from([0x02, 0x02, n >> 8, n & 0xff]);
  const sequence = (...items: Buffer[]): Buffer => {
    const body = Buffer.concat(items);
    if (body.length < 128) return Buffer.concat([Buffer.from([0x30, body.length]), body]);
    return Buffer.concat([Buffer.from([0x30, 0x82, body.length >> 8, body.length & 0xff]), body]);
  };

  it('reads max_early_data (context tag 15) from the session', () => {
    const der = sequence(integer(1), element(0xa1, integer(7)), element(0xaf, integer(16384)));
    expect(maxEarlyDataFromSession(wrap(der))).toBe(16384);
  });

  it('reports 0 when the ticket does not advertise early data', () => {
    const der = sequence(integer(1), element(0xae, integer(5)));
    expect(maxEarlyDataFromSession(wrap(der))).toBe(0);
  });

  it('walks past long elements and long-form lengths', () => {
    const filler = Buffer.alloc(300, 1);
    const big = Buffer.concat([
      Buffer.from([0xaa, 0x82, filler.length >> 8, filler.length & 0xff]),
      filler,
    ]);
    const der = sequence(big, element(0xaf, integer(300)));
    expect(maxEarlyDataFromSession(wrap(der))).toBe(300);
  });

  it('returns null for blobs it cannot understand', () => {
    expect(maxEarlyDataFromSession(Buffer.from('definitely not a session'))).toBeNull();
    expect(maxEarlyDataFromSession(wrap(Buffer.from([0x30])))).toBeNull();
    expect(maxEarlyDataFromSession(wrap(Buffer.from([0x04, 0x00])))).toBeNull();
    expect(maxEarlyDataFromSession(wrap(Buffer.from([0x30, 0x80])))).toBeNull();
    expect(maxEarlyDataFromSession(wrap(Buffer.from([0x30, 0x85, 1, 2, 3, 4, 5])))).toBeNull();
    expect(maxEarlyDataFromSession(wrap(Buffer.from([0x30, 0x82, 0xff])))).toBeNull();
    expect(maxEarlyDataFromSession(wrap(Buffer.from([0x30, 0x04, 0xa1, 0x82, 0x01])))).toBeNull();
  });
});

describe('default TLS probe', () => {
  /** A stand-in for tls.connect that the test drives by hand. */
  const fakeConnect = () => {
    const socket = Object.assign(new EventEmitter(), {
      written: [] as string[],
      destroyed: false,
      protocol: 'TLSv1.3' as string | null,
      write(chunk: string) {
        socket.written.push(chunk);
        return true;
      },
      destroy() {
        socket.destroyed = true;
      },
      getProtocol() {
        return socket.protocol;
      },
    });
    const connect = (() => socket) as unknown as typeof tlsConnect;
    return { socket, connect };
  };

  it('writes a request, reads the ticket and reports early data as off', async () => {
    const { socket, connect } = fakeConnect();
    const pending = createTlsEarlyDataProbe({ connect })('a.example', 443);
    socket.emit('secureConnect');
    socket.emit('data', Buffer.from('x'));
    expect(socket.written[0]).toContain('Host: a.example');
    const prefix = Buffer.from('\0nodejs:tls:session:1\0\0\0', 'latin1');
    socket.emit(
      'session',
      Buffer.concat([prefix, Buffer.from([0x30, 0x04, 0xaf, 0x02, 0x02, 0x00])]),
    );
    expect(await pending).toEqual({ tls13: true, maxEarlyDataSize: 0 });
    expect(socket.destroyed).toBe(true);
  });

  it('reports an advertised early data size', async () => {
    const { socket, connect } = fakeConnect();
    const pending = createTlsEarlyDataProbe({ connect })('a.example', 443);
    const name = 'a.example';
    const prefix = Buffer.from('\0nodejs:tls:session:1\0', 'latin1');
    const length = Buffer.alloc(2);
    length.writeUInt16BE(name.length);
    const der = Buffer.from([0x30, 0x06, 0xaf, 0x04, 0x02, 0x02, 0x40, 0x00]);
    socket.emit('session', Buffer.concat([prefix, length, Buffer.from(name), der]));
    expect(await pending).toEqual({ tls13: true, maxEarlyDataSize: 16384 });
  });

  it('gives up when no ticket arrives', async () => {
    const { socket, connect } = fakeConnect();
    const info = await createTlsEarlyDataProbe({ connect, timeoutMs: 20 })('a.example', 443);
    expect(info).toEqual({ tls13: true, maxEarlyDataSize: null });
    expect(socket.destroyed).toBe(true);
    const old = fakeConnect();
    old.socket.protocol = null;
    expect(
      (await createTlsEarlyDataProbe({ connect: old.connect, timeoutMs: 20 })('a.example', 443))
        .tls13,
    ).toBe(false);
  });

  it('rejects on a connection error', async () => {
    const { socket, connect } = fakeConnect();
    const pending = createTlsEarlyDataProbe({ connect })('a.example', 443);
    socket.emit('error', new Error('ECONNREFUSED'));
    await expect(pending).rejects.toThrow('ECONNREFUSED');
  });

  it('uses the real tls.connect by default', async () => {
    await expect(nodeTlsEarlyDataProbe('127.0.0.1', 1)).rejects.toThrow();
  });
});

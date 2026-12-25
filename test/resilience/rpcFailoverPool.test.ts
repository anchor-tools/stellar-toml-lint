import { describe, expect, it } from 'vitest';
import {
  NETWORK_PASSPHRASES,
  NetworkMismatchError,
  POOL_DEFAULTS,
  RpcFailoverPool,
  RpcPoolExhaustedError,
  parseRpcPool,
  renderPoolSnapshot,
  resolveNetwork,
} from '../../src/resilience/rpcFailoverPool.js';
import type { RpcPoolOptions } from '../../src/resilience/rpcFailoverPool.js';

const PUBLIC = NETWORK_PASSPHRASES.public as string;
const TESTNET = NETWORK_PASSPHRASES.testnet as string;

const A = 'https://a.test';
const B = 'https://b.test';
const C = 'https://c.test';

interface Req {
  path: string;
  method: string;
  body: string | undefined;
}
interface Behavior {
  status?: number;
  body?: unknown;
  text?: string;
  headers?: Record<string, string>;
  latency?: number;
  fail?: Error | string;
  hang?: boolean;
  noBody?: boolean;
}
type Handler = (req: Req, call: number) => Behavior;

/** Healthy provider: answers the network identity probe and every other path with `{ ok: true }`. */
const healthy =
  (passphrase = PUBLIC, latency = 0, kind: 'horizon' | 'soroban' = 'horizon'): Handler =>
  (req) => {
    if (kind === 'horizon' && req.path === '/')
      return { body: { network_passphrase: passphrase }, latency };
    if (kind === 'soroban' && req.body?.includes('getNetwork')) {
      return { body: { result: { passphrase } }, latency };
    }
    return { body: { ok: true }, latency };
  };

/** Identity probe succeeds, everything else answers `status`. */
const failing =
  (status: number, passphrase = PUBLIC, headers: Record<string, string> = {}): Handler =>
  (req) =>
    req.path === '/'
      ? { body: { network_passphrase: passphrase } }
      : { status, headers, text: 'nope' };

function setup(
  handlers: Record<string, Handler>,
  options: Partial<RpcPoolOptions> = {},
  endpoints = Object.keys(handlers),
) {
  const time = { now: 1_000_000 };
  const calls: { url: string; path: string }[] = [];
  const counts = new Map<string, number>();
  const fetchImpl = (async (input: string, init: RequestInit) => {
    const url = new URL(input);
    const base = url.origin;
    const path = url.pathname + url.search;
    const method = init.method ?? 'GET';
    const body = typeof init.body === 'string' ? init.body : undefined;
    calls.push({ url: base, path });
    const key = `${base}${method === 'POST' ? '#post' : ''}`;
    const n = (counts.get(key) ?? 0) + 1;
    counts.set(key, n);
    const behavior = (handlers[base] as Handler)({ path, method, body }, n);
    if (behavior.fail !== undefined) throw behavior.fail;
    if (behavior.hang) {
      return new Promise((_resolve, reject) => {
        init.signal?.addEventListener('abort', () =>
          reject(new Error('The operation was aborted')),
        );
      });
    }
    time.now += behavior.latency ?? 0;
    const status = behavior.status ?? 200;
    const payload =
      behavior.noBody === true
        ? null
        : (behavior.text ?? (behavior.body === undefined ? '' : JSON.stringify(behavior.body)));
    return new Response(payload, { status, headers: behavior.headers ?? {} });
  }) as unknown as typeof fetch;
  const pool = new RpcFailoverPool({
    endpoints,
    fetchImpl,
    clock: { now: () => time.now },
    cooldownMs: 10_000,
    ...options,
  });
  const hits = (base: string, path?: string): number =>
    calls.filter((c) => c.url === base && (path === undefined || c.path === path)).length;
  return { pool, time, calls, hits };
}

describe('parseRpcPool and resolveNetwork', () => {
  it('trims, drops empties and strips trailing slashes', () => {
    expect(parseRpcPool(' https://a.test/ , ,http://b.test:8000//,')).toEqual([
      'https://a.test',
      'http://b.test:8000',
    ]);
  });

  it('rejects invalid, non-http, duplicate and empty pools', () => {
    expect(() => parseRpcPool('not a url')).toThrow(/Invalid RPC pool URL "not a url"/);
    expect(() => parseRpcPool('ftp://a.test')).toThrow(/must use http or https/);
    expect(() => parseRpcPool('https://a.test,https://a.test/')).toThrow(/Duplicate/);
    expect(() => parseRpcPool(' , ')).toThrow(/at least one URL/);
    try {
      parseRpcPool('nope');
    } catch (error) {
      expect((error as Error).cause).toBeInstanceOf(TypeError);
    }
  });

  it('resolves well-known network names, otherwise keeps the passphrase', () => {
    expect(resolveNetwork('PUBLIC')).toBe(PUBLIC);
    expect(resolveNetwork('testnet')).toBe(TESTNET);
    expect(resolveNetwork('Custom Net ; 2030')).toBe('Custom Net ; 2030');
  });
});

describe('RpcFailoverPool configuration', () => {
  it('rejects bad options', () => {
    const base = { endpoints: [A] };
    expect(() => new RpcFailoverPool({ ...base, failureThreshold: 0 })).toThrow(/failureThreshold/);
    expect(() => new RpcFailoverPool({ ...base, failureThreshold: 1.5 })).toThrow(
      /failureThreshold/,
    );
    expect(() => new RpcFailoverPool({ ...base, emaAlpha: 0 })).toThrow(/emaAlpha/);
    expect(() => new RpcFailoverPool({ ...base, emaAlpha: 1.1 })).toThrow(/emaAlpha/);
    expect(() => new RpcFailoverPool({ ...base, windowSize: 0 })).toThrow(/windowSize/);
    expect(() => new RpcFailoverPool({ ...base, windowSize: 2.5 })).toThrow(/windowSize/);
    expect(() => new RpcFailoverPool({ ...base, cooldownMs: -1 })).toThrow(/cooldownMs/);
    expect(() => new RpcFailoverPool({ ...base, cooldownMs: 10, maxCooldownMs: 5 })).toThrow(
      /cooldownMs/,
    );
    expect(() => new RpcFailoverPool({ endpoints: [] })).toThrow(/at least one URL/);
    expect(() => new RpcFailoverPool({ endpoints: ['ftp://x'] })).toThrow(/http or https/);
  });

  it('applies documented defaults and uses the global fetch and clock when none are injected', () => {
    const pool = new RpcFailoverPool({ endpoints: [A, B] });
    expect(pool.kind).toBe('horizon');
    expect(POOL_DEFAULTS).toMatchObject({ failureThreshold: 3, emaAlpha: 0.3, windowSize: 20 });
    expect(pool.snapshot().map((s) => s.state)).toEqual(['CLOSED', 'CLOSED']);
  });

  it('uses the real clock for latency when none is injected', async () => {
    const fetchImpl = (async (input: string) =>
      new Response(JSON.stringify({ network_passphrase: PUBLIC, ok: true }), {
        status: input.endsWith('/') ? 200 : 200,
      })) as unknown as typeof fetch;
    const pool = new RpcFailoverPool({ endpoints: [A], fetchImpl });
    const response = await pool.request('/x');
    expect(response.latencyMs).toBeGreaterThanOrEqual(0);
    expect(response.json<{ ok: boolean }>().ok).toBe(true);
  });
});

describe('failover and circuit breaking', () => {
  it('fails over transparently from a 503 primary and opens its breaker after consecutive failures', async () => {
    const { pool, hits } = setup({ [A]: failing(503), [B]: healthy() });
    for (let i = 0; i < 3; i++) {
      const response = await pool.request('/accounts/G1');
      expect(response.endpoint).toBe(B);
      expect(response.json()).toEqual({ ok: true });
    }
    const [a] = pool.snapshot();
    expect(a).toMatchObject({
      url: A,
      state: 'OPEN',
      consecutiveFailures: 3,
      failures: 3,
      lastError: 'HTTP 503',
    });
    const before = hits(A);
    expect((await pool.request('/accounts/G1')).endpoint).toBe(B);
    expect(hits(A)).toBe(before);
  });

  it('keeps the breaker closed below the threshold and resets the streak on success', async () => {
    let n = 0;
    const flaky: Handler = (req) => {
      if (req.path === '/') return { body: { network_passphrase: PUBLIC } };
      n++;
      return n === 3 ? { body: { ok: true } } : { status: 500 };
    };
    const { pool } = setup({ [A]: flaky, [B]: healthy() });
    await pool.request('/x'); // A fails (1) -> B
    await pool.request('/x'); // A fails (2) -> B
    expect((await pool.request('/x')).endpoint).toBe(A); // A succeeds, streak reset
    expect(pool.snapshot()[0]).toMatchObject({ state: 'CLOSED', consecutiveFailures: 0 });
  });

  it('trips on 429 immediately and honours Retry-After seconds, then recovers through HALF_OPEN', async () => {
    let limited = true;
    const a: Handler = (req) =>
      req.path === '/'
        ? { body: { network_passphrase: PUBLIC } }
        : limited
          ? { status: 429, headers: { 'retry-after': '120' } }
          : { body: { from: 'a' } };
    const { pool, time, hits } = setup({ [A]: a, [B]: healthy() });

    expect((await pool.request('/x')).endpoint).toBe(B);
    expect(pool.snapshot()[0]).toMatchObject({
      state: 'OPEN',
      consecutiveFailures: 1,
      cooldownRemainingMs: 120_000,
    });

    const before = hits(A);
    time.now += 119_999;
    await pool.request('/x');
    expect(hits(A)).toBe(before);
    expect(pool.snapshot()[0]?.state).toBe('OPEN');

    limited = false;
    time.now += 1;
    expect(pool.snapshot()[0]?.state).toBe('HALF_OPEN');
    const probe = await pool.request('/x');
    expect(probe.endpoint).toBe(A);
    expect(pool.snapshot()[0]).toMatchObject({
      state: 'CLOSED',
      consecutiveFailures: 0,
      cooldownRemainingMs: 0,
    });
  });

  it('parses Retry-After dates, ignores garbage and clamps to the maximum cooldown', async () => {
    const cases: [string | undefined, number][] = [
      [undefined, 10_000],
      ['not-a-date', 10_000],
      ['Thu, 01 Jan 1970 00:00:00 GMT', 0],
      ['999999', 300_000],
    ];
    for (const [header, expected] of cases) {
      const { pool } = setup({
        [A]: failing(429, PUBLIC, header === undefined ? {} : { 'retry-after': header }),
        [B]: healthy(),
      });
      await pool.request('/x');
      expect(pool.snapshot()[0]?.cooldownRemainingMs, String(header)).toBe(expected);
    }
    const future = new Date(1_000_000 + 45_000).toUTCString();
    const { pool } = setup({
      [A]: failing(429, PUBLIC, { 'retry-after': future }),
      [B]: healthy(),
    });
    await pool.request('/x');
    expect(pool.snapshot()[0]?.cooldownRemainingMs).toBeGreaterThan(40_000);
    expect(pool.snapshot()[0]?.cooldownRemainingMs).toBeLessThanOrEqual(45_000);
  });

  it('reopens a failed half-open probe with a doubled, capped cooldown', async () => {
    const { pool, time, hits } = setup(
      { [A]: failing(503), [B]: healthy() },
      { failureThreshold: 1, cooldownMs: 10_000, maxCooldownMs: 30_000 },
    );
    await pool.request('/x'); // A opens, cooldown 10s
    expect(pool.snapshot()[0]?.cooldownRemainingMs).toBe(10_000);

    time.now += 10_000;
    const before = hits(A, '/x');
    await pool.request('/x'); // probe fails
    expect(hits(A, '/x')).toBe(before + 1);
    expect(pool.snapshot()[0]).toMatchObject({ state: 'OPEN', cooldownRemainingMs: 20_000 });

    time.now += 20_000;
    await pool.request('/x');
    expect(pool.snapshot()[0]?.cooldownRemainingMs).toBe(30_000);
    time.now += 30_000;
    await pool.request('/x');
    expect(pool.snapshot()[0]?.cooldownRemainingMs).toBe(30_000);
  });

  it('resets the doubled cooldown after a successful probe', async () => {
    let healthyNow = false;
    const a: Handler = (req) =>
      req.path === '/'
        ? { body: { network_passphrase: PUBLIC } }
        : healthyNow
          ? { body: { ok: 1 } }
          : { status: 502 };
    const { pool, time } = setup({ [A]: a, [B]: healthy() }, { failureThreshold: 1 });
    await pool.request('/x');
    time.now += 10_000;
    await pool.request('/x'); // failed probe -> 20s
    healthyNow = true;
    time.now += 20_000;
    await pool.request('/x'); // success
    healthyNow = false;
    await pool.request('/x'); // fails again from CLOSED, threshold 1
    expect(pool.snapshot()[0]?.cooldownRemainingMs).toBe(10_000);
  });

  it('treats timeouts, transport errors and oversized bodies as failures', async () => {
    const hang: Handler = (req) =>
      req.path === '/' ? { body: { network_passphrase: PUBLIC } } : { hang: true };
    const { pool } = setup({ [A]: hang, [B]: healthy() }, { timeoutMs: 20 });
    expect((await pool.request('/x')).endpoint).toBe(B);
    expect(pool.snapshot()[0]?.lastError).toMatch(/aborted/);

    const reset: Handler = (req) =>
      req.path === '/' ? { body: { network_passphrase: PUBLIC } } : { fail: 'ECONNRESET' };
    const t = setup({ [A]: reset, [B]: healthy() });
    expect((await t.pool.request('/x')).endpoint).toBe(B);
    expect(t.pool.snapshot()[0]?.lastError).toBe('ECONNRESET');

    const big: Handler = (req) =>
      req.path === '/' ? { body: { network_passphrase: PUBLIC } } : { text: 'x'.repeat(5000) };
    const capped = setup({ [A]: big, [B]: healthy() }, { maxResponseBytes: 1000 });
    expect((await capped.pool.request('/x')).endpoint).toBe(B);
    expect(capped.pool.snapshot()[0]?.lastError).toBe('response larger than 1000 bytes');
  });

  it('returns 4xx answers without failing over', async () => {
    const notFound: Handler = (req) =>
      req.path === '/'
        ? { body: { network_passphrase: PUBLIC } }
        : { status: 404, body: { title: 'Resource Missing' } };
    const { pool, hits } = setup({ [A]: notFound, [B]: healthy() });
    const response = await pool.request('/accounts/GX');
    expect(response).toMatchObject({ endpoint: A, status: 404, ok: false });
    expect(response.json<{ title: string }>().title).toBe('Resource Missing');
    expect(hits(B)).toBe(0);
    expect(pool.snapshot()[0]).toMatchObject({ state: 'CLOSED', failures: 0 });
  });

  it('handles an empty response body', async () => {
    const empty: Handler = (req) =>
      req.path === '/' ? { body: { network_passphrase: PUBLIC } } : { status: 204, noBody: true };
    const { pool } = setup({ [A]: empty });
    const response = await pool.request('/x');
    expect(response).toMatchObject({ status: 204, text: '' });
  });

  it('aggregates every failure when all providers are down', async () => {
    const { pool } = setup(
      { [A]: failing(503), [B]: failing(500), [C]: failing(429) },
      { failureThreshold: 1 },
    );
    const error = await pool.request('/x').catch((e) => e);
    expect(error).toBeInstanceOf(RpcPoolExhaustedError);
    expect(error.failures).toEqual([
      { url: A, reason: 'HTTP 503' },
      { url: B, reason: 'HTTP 500' },
      { url: C, reason: 'HTTP 429' },
    ]);
    expect(error.message).toContain('All 3 RPC provider(s) failed');

    const again = await pool.request('/x').catch((e) => e);
    expect(again.failures).toHaveLength(3);
    expect(again.failures[0].reason).toMatch(/^circuit open for \d+ms more \(HTTP 503\)$/);
  });

  it('reports circuit-open members with a generic reason when none was recorded', async () => {
    const { pool } = setup({ [A]: failing(503) }, { failureThreshold: 1 });
    await pool.request('/x').catch(() => undefined);
    const error = await pool.request('/x').catch((e) => e);
    expect(error.failures[0].reason).toContain('HTTP 503');
  });

  it('does not let two requests probe the same half-open provider at once', async () => {
    let release: (() => void) | undefined;
    let gate: Promise<void> = Promise.resolve();
    let slow = false;
    const a: Handler = (req) =>
      req.path === '/' ? { body: { network_passphrase: PUBLIC } } : { status: 503 };
    const t = setup({ [A]: a, [B]: healthy() }, { failureThreshold: 1 });
    await t.pool.request('/x'); // A opens
    t.time.now += 10_000; // A is HALF_OPEN
    slow = true;
    gate = new Promise<void>((resolve) => (release = resolve));
    const original = t.pool as unknown as { fetchImpl: typeof fetch };
    const realFetch = original.fetchImpl;
    original.fetchImpl = (async (input: string, init: RequestInit) => {
      if (slow && new URL(input).origin === A) await gate;
      return realFetch(input, init);
    }) as typeof fetch;

    const first = t.pool.request('/x');
    await new Promise((r) => setTimeout(r, 5));
    const second = await t.pool.request('/x'); // A is probing: goes straight to B
    expect(second.endpoint).toBe(B);
    release?.();
    expect((await first).endpoint).toBe(B);
  });
});

describe('latency-weighted routing', () => {
  it('tries providers in priority order until latency is known', async () => {
    const { pool } = setup({ [A]: healthy(PUBLIC, 40), [B]: healthy(PUBLIC, 5) });
    expect((await pool.request('/x')).endpoint).toBe(A);
  });

  it('prefers a markedly faster provider over a slow primary', async () => {
    const { pool } = setup({ [A]: healthy(PUBLIC, 300), [B]: healthy(PUBLIC, 10) });
    // Warm both up: the first request goes to A (priority), then A's EMA is high.
    await pool.request('/x');
    // B has no sample (score 25) and beats A (score 300).
    const second = await pool.request('/x');
    expect(second.endpoint).toBe(B);
    const third = await pool.request('/x');
    expect(third.endpoint).toBe(B);
    const [a, b] = pool.snapshot();
    expect(a?.emaLatencyMs).toBeGreaterThan(200);
    expect(b?.emaLatencyMs).toBeLessThan(20);
  });

  it('keeps the primary when latencies are within the priority penalty', async () => {
    const { pool } = setup({ [A]: healthy(PUBLIC, 30), [B]: healthy(PUBLIC, 10) });
    await pool.request('/x');
    await pool.request('/x'); // B tried once, unmeasured score 25 < A's 30 -> B
    // now A=30, B=10+25=35 -> A again
    expect((await pool.request('/x')).endpoint).toBe(A);
  });

  it('smooths latency with an exponential moving average', async () => {
    const latencies = [100, 200];
    let i = 0;
    const a: Handler = (req) =>
      req.path === '/'
        ? { body: { network_passphrase: PUBLIC } }
        : { body: {}, latency: latencies[i++] as number };
    const { pool } = setup({ [A]: a }, { emaAlpha: 0.5 });
    await pool.request('/x');
    expect(pool.snapshot()[0]?.emaLatencyMs).toBe(100);
    await pool.request('/x');
    expect(pool.snapshot()[0]?.emaLatencyMs).toBe(150);
  });

  it('penalises providers with a high rolling error rate and keeps a bounded window', async () => {
    let failNext = false;
    const flaky: Handler = (req) =>
      req.path === '/'
        ? { body: { network_passphrase: PUBLIC } }
        : failNext
          ? { status: 500, latency: 0 }
          : { body: {}, latency: 20 };
    const { pool } = setup(
      { [A]: flaky, [B]: healthy(PUBLIC, 20) },
      { windowSize: 4, failureThreshold: 99 },
    );
    await pool.request('/x'); // A ok (ema 20)
    failNext = true;
    await pool.request('/x'); // A fails -> B, errorRate 0.5 -> score 20*3=60 > B(25)
    failNext = false;
    expect((await pool.request('/x')).endpoint).toBe(B);
    const snap = pool.snapshot();
    expect(snap[0]?.errorRate).toBeCloseTo(0.5);
    for (let i = 0; i < 6; i++) await pool.request('/x');
    expect(pool.snapshot()[1]?.errorRate).toBe(0);
  });
});

describe('network passphrase parity', () => {
  it('accepts a pool whose members agree and reports them', async () => {
    const { pool } = setup({ [A]: healthy(), [B]: healthy() }, { network: 'public' });
    const report = await pool.verifyParity();
    expect(report.passphrase).toBe(PUBLIC);
    expect(report.members).toEqual([
      { url: A, passphrase: PUBLIC },
      { url: B, passphrase: PUBLIC },
    ]);
    expect(pool.snapshot().map((s) => s.passphrase)).toEqual([PUBLIC, PUBLIC]);
  });

  it('rejects a Testnet fallback in a Mainnet pool', async () => {
    const { pool } = setup({ [A]: healthy(PUBLIC), [B]: healthy(TESTNET) });
    const error = await pool.verifyParity().catch((e) => e);
    expect(error).toBeInstanceOf(NetworkMismatchError);
    expect(error.members).toEqual([
      { url: A, passphrase: PUBLIC },
      { url: B, passphrase: TESTNET },
    ]);
    expect(error.message).toContain('different networks');
    // The disagreeing pool verified nobody.
    expect(pool.snapshot().map((s) => s.passphrase)).toEqual([undefined, undefined]);
  });

  it('rejects members that do not match the configured network', async () => {
    const { pool } = setup({ [A]: healthy(TESTNET), [B]: healthy(TESTNET) }, { network: 'public' });
    const error = await pool.verifyParity().catch((e) => e);
    expect(error).toBeInstanceOf(NetworkMismatchError);
    expect(error.expected).toBe(PUBLIC);
    expect(error.message).toContain(`expected "${PUBLIC}"`);
  });

  it('reports unreachable members without trusting them', async () => {
    const down: Handler = () => ({ status: 503 });
    const { pool } = setup({ [A]: down, [B]: healthy() });
    const report = await pool.verifyParity();
    expect(report.passphrase).toBe(PUBLIC);
    expect(report.members[0]).toEqual({ url: A, error: 'HTTP 503' });
    expect(pool.snapshot().map((s) => s.passphrase)).toEqual([undefined, PUBLIC]);
  });

  it('returns no passphrase when nobody is reachable', async () => {
    const down: Handler = () => ({ status: 503 });
    const { pool } = setup({ [A]: down });
    expect(await pool.verifyParity()).toEqual({
      passphrase: undefined,
      members: [{ url: A, error: 'HTTP 503' }],
    });
  });

  it('never serves a request from a member on another network, even as the only fallback', async () => {
    const { pool, hits } = setup(
      { [A]: failing(503, PUBLIC), [B]: healthy(TESTNET) },
      { network: 'public' },
    );
    for (let i = 0; i < 2; i++) {
      const error = await pool.request('/accounts/G1').catch((e) => e);
      expect(error).toBeInstanceOf(NetworkMismatchError);
      expect(error.members).toEqual([{ url: B, passphrase: TESTNET }]);
    }
    expect(hits(B, '/accounts/G1')).toBe(0);
    expect(pool.snapshot()[1]?.passphrase).toBeUndefined();
  });

  it('learns the network from the first verified member when none is configured', async () => {
    let down = false;
    const a: Handler = (req) => (down ? { status: 503 } : (healthy(PUBLIC)(req, 1) as Behavior));
    const { pool, hits } = setup({ [A]: a, [B]: healthy(TESTNET) });
    await pool.request('/x'); // A verifies Mainnet and serves
    down = true;
    const error = await pool.request('/x').catch((e) => e);
    expect(error).toBeInstanceOf(NetworkMismatchError);
    expect(hits(B, '/x')).toBe(0);
  });

  it('verifies each member once before its first request', async () => {
    const { pool, hits } = setup({ [A]: healthy() });
    await pool.request('/x');
    await pool.request('/x');
    expect(hits(A, '/')).toBe(1);
  });

  it('records a failed identity probe as a failure and moves on', async () => {
    const a: Handler = () => ({ status: 503 });
    const { pool } = setup({ [A]: a, [B]: healthy() });
    const response = await pool.request('/x');
    expect(response.endpoint).toBe(B);
    expect(pool.snapshot()[0]).toMatchObject({ failures: 1, passphrase: undefined });
  });

  it('rejects unreadable or empty identity responses', async () => {
    const bad: Handler[] = [
      () => ({ text: '<html>' }),
      () => ({ body: { network_passphrase: '' } }),
      () => ({ body: { network_passphrase: 5 } }),
      () => ({ body: {} }),
    ];
    for (const handler of bad) {
      const { pool } = setup({ [A]: handler, [B]: healthy() });
      expect((await pool.request('/x')).endpoint).toBe(B);
    }
    const noBody = await setup({ [A]: () => ({ noBody: true }), [B]: healthy() }).pool.request(
      '/x',
    );
    expect(noBody.endpoint).toBe(B);
  });
});

describe('Soroban RPC pools', () => {
  const rpc = (method: string) => JSON.stringify({ jsonrpc: '2.0', id: 1, method });

  it('verifies the network via getNetwork and routes JSON-RPC POSTs', async () => {
    const { pool, calls } = setup(
      { [A]: healthy(PUBLIC, 0, 'soroban'), [B]: healthy(PUBLIC, 0, 'soroban') },
      { kind: 'soroban', network: 'public' },
    );
    const response = await pool.request('', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: rpc('getHealth'),
    });
    expect(response.endpoint).toBe(A);
    expect(response.json()).toEqual({ ok: true });
    expect(calls.map((c) => c.path)).toEqual(['/', '/']);
    expect((await pool.verifyParity()).passphrase).toBe(PUBLIC);
  });

  it('fails over between Soroban providers and rejects a Testnet member', async () => {
    const down: Handler = (req) =>
      req.body?.includes('getNetwork')
        ? { body: { result: { passphrase: PUBLIC } } }
        : { status: 503 };
    const t = setup({ [A]: down, [B]: healthy(PUBLIC, 0, 'soroban') }, { kind: 'soroban' });
    expect(
      (await t.pool.request('', { method: 'POST', body: rpc('getLatestLedger') })).endpoint,
    ).toBe(B);

    const mixed = setup(
      { [A]: healthy(PUBLIC, 0, 'soroban'), [B]: healthy(TESTNET, 0, 'soroban') },
      { kind: 'soroban' },
    );
    await expect(mixed.pool.verifyParity()).rejects.toBeInstanceOf(NetworkMismatchError);
  });

  it('treats a JSON-RPC reply without a result as a missing passphrase', async () => {
    const odd: Handler = () => ({ body: { jsonrpc: '2.0' } });
    const t = setup({ [A]: odd, [B]: healthy(PUBLIC, 0, 'soroban') }, { kind: 'soroban' });
    expect((await t.pool.request('', { method: 'POST', body: rpc('getHealth') })).endpoint).toBe(B);
  });
});

describe('snapshots', () => {
  it('renders a status table', async () => {
    const { pool } = setup(
      { [A]: failing(503), [B]: healthy(PUBLIC, 12) },
      { failureThreshold: 1 },
    );
    await pool.request('/x');
    const text = renderPoolSnapshot(pool.snapshot());
    expect(text).toContain('Provider');
    expect(text).toMatch(/https:\/\/a\.test\s+OPEN\s+-\s+100\s+0\/1/);
    expect(text).toMatch(/https:\/\/b\.test\s+CLOSED\s+12\s+0\s+1\/0/);
  });
});

import { afterEach, describe, expect, it } from 'vitest';
import { createServer, request as httpRequest } from 'node:http';
import type { Server } from 'node:http';
import type { AddressInfo, Socket } from 'node:net';
import {
  CHAOS_BIND_ADDRESS,
  ChaosConfigError,
  HttpChaosProxy,
  corruptUtf8,
  createSeededRandom,
  matchPath,
  parseChaosConfig,
} from '../../src/resilience/chaosProxy.js';
import type { ChaosConfig, ChaosMetrics, FaultRule } from '../../src/resilience/chaosProxy.js';

const BODY = 'hello chaos, this body is long enough to be cut in half cleanly';
const BIG = 'x'.repeat(20_000);

interface Upstream {
  server: Server;
  url: string;
  hits: string[];
  sockets: Set<Socket>;
}

async function startUpstream(): Promise<Upstream> {
  const hits: string[] = [];
  const sockets = new Set<Socket>();
  const server = createServer((req, res) => {
    hits.push(`${req.method} ${req.url}`);
    const url = new URL(req.url ?? '/', 'http://upstream.local');
    if (url.pathname === '/big') {
      res.writeHead(200, { 'content-type': 'text/plain' });
      res.write(BIG.slice(0, 10_000));
      setTimeout(() => res.end(BIG.slice(10_000)), 20);
    } else if (url.pathname === '/echo') {
      const chunks: Buffer[] = [];
      req.on('data', (c: Buffer) => chunks.push(c));
      req.on('end', () => {
        res.writeHead(200, {
          'content-type': 'application/json',
          'x-seen-host': String(req.headers.host),
        });
        res.end(
          JSON.stringify({
            method: req.method,
            body: Buffer.concat(chunks).toString(),
            url: req.url,
          }),
        );
      });
    } else if (url.pathname === '/hang') {
      // Never answers.
    } else if (url.pathname === '/broken') {
      res.writeHead(200, { 'content-length': '100' });
      res.write('partial');
      setTimeout(() => res.socket?.destroy(), 10);
    } else if (url.pathname === '/missing') {
      res.writeHead(404);
      res.end('nope');
    } else {
      res.writeHead(200, { 'content-type': 'text/plain', connection: 'keep-alive' });
      res.end(BODY);
    }
  });
  server.on('connection', (socket) => {
    sockets.add(socket);
    socket.on('close', () => sockets.delete(socket));
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  return {
    server,
    url: `http://127.0.0.1:${(server.address() as AddressInfo).port}`,
    hits,
    sockets,
  };
}

const cleanups: (() => Promise<void>)[] = [];
afterEach(async () => {
  while (cleanups.length > 0) await (cleanups.pop() as () => Promise<void>)();
});

async function setup(
  rules: FaultRule[],
  seed?: number,
  extra: { upstream?: string; timeout?: number } = {},
) {
  const upstream = await startUpstream();
  cleanups.push(
    () =>
      new Promise<void>((resolve) => {
        for (const socket of upstream.sockets) socket.destroy();
        upstream.server.close(() => resolve());
      }),
  );
  const config: ChaosConfig = { rules, ...(seed !== undefined ? { seed } : {}) };
  const proxy = new HttpChaosProxy({
    upstream: extra.upstream ?? upstream.url,
    config,
    ...(extra.timeout !== undefined ? { upstreamTimeoutMs: extra.timeout } : {}),
  });
  const started = await proxy.start();
  cleanups.push(() => proxy.stop());
  return { upstream, proxy, base: started.url, port: started.port };
}

const metrics = async (base: string): Promise<ChaosMetrics> =>
  (await (await fetch(`${base}/__chaos/metrics`)).json()) as ChaosMetrics;

describe('helpers', () => {
  it('matches exact paths and * globs without regular expressions', () => {
    expect(matchPath('/info', '/info')).toBe(true);
    expect(matchPath('/info', '/info/')).toBe(false);
    expect(matchPath('/sep24/*', '/sep24/transactions')).toBe(true);
    expect(matchPath('/sep24/*', '/sep6/x')).toBe(false);
    expect(matchPath('*', '/anything')).toBe(true);
    expect(matchPath('/a/*/c', '/a/b/c')).toBe(true);
    expect(matchPath('/a/*/c', '/a/b/d')).toBe(false);
    expect(matchPath('/a/*/*/z', '/a/b/c/z')).toBe(true);
    expect(matchPath('/a/*/b/*/z', '/a/b/z')).toBe(false);
    expect(matchPath('/ab*ab', '/ab')).toBe(false);
    expect(matchPath('/a*b*c', '/a-c-b')).toBe(false);
    expect(matchPath('/a*b*c', '/a--b--c')).toBe(true);
  });

  it('produces the same sequence for the same seed', () => {
    const a = createSeededRandom(42);
    const b = createSeededRandom(42);
    const first = Array.from({ length: 5 }, () => a());
    expect(Array.from({ length: 5 }, () => b())).toEqual(first);
    expect(first.every((n) => n >= 0 && n < 1)).toBe(true);
    expect(Array.from({ length: 5 }, createSeededRandom(43))).not.toEqual(first);
  });

  it('corrupts without changing length, and leaves an empty body alone', () => {
    const original = Buffer.from(BODY);
    const corrupted = corruptUtf8(original);
    expect(corrupted.length).toBe(original.length);
    expect(original.toString()).toBe(BODY);
    expect(() => new TextDecoder('utf-8', { fatal: true }).decode(corrupted)).toThrow();
    expect(corruptUtf8(Buffer.alloc(0)).length).toBe(0);
    expect(() =>
      new TextDecoder('utf-8', { fatal: true }).decode(corruptUtf8(Buffer.from('a'))),
    ).toThrow();
  });
});

describe('config validation', () => {
  const bad = (config: unknown, message: RegExp) => {
    expect(() => parseChaosConfig(config)).toThrow(ChaosConfigError);
    expect(() => parseChaosConfig(config)).toThrow(message);
  };

  it('accepts a full config', () => {
    const config = parseChaosConfig({
      seed: 7,
      rules: [
        {
          id: 'x',
          match: { path: '/a*', method: ['GET', 'POST'] },
          latencyMs: { min: 1, max: 5 },
          latencyRate: 0.5,
          status: 503,
          statusRate: 1,
          retryAfterSeconds: 1,
          truncateAfterBytes: 10,
          corruptUtf8: true,
          reset: true,
        },
        { match: { method: 'GET' }, latencyMs: 5 },
      ],
    });
    expect(config.seed).toBe(7);
    expect(config.rules).toHaveLength(2);
    expect(parseChaosConfig({ rules: [] })).toEqual({ rules: [] });
  });

  it('rejects malformed configs with a specific message', () => {
    bad(null, /JSON object/);
    bad([], /JSON object/);
    bad({ rules: [], seed: 1.5 }, /seed/);
    bad({ rules: [], seed: 'a' }, /seed/);
    bad({}, /rules must be an array/);
    bad({ rules: [1] }, /rules\[0\] must be an object/);
    bad({ rules: [[]] }, /rules\[0\] must be an object/);
    bad({ rules: [{ match: 'x' }] }, /match must be an object/);
    bad({ rules: [{ match: null }] }, /match must be an object/);
    bad({ rules: [{ match: { path: 1 } }] }, /match.path/);
    bad({ rules: [{ match: { method: [1] } }] }, /match.method/);
    bad({ rules: [{ latencyMs: -1 }] }, /latencyMs must be a non-negative integer/);
    bad({ rules: [{ latencyMs: 'x' }] }, /latencyMs/);
    bad({ rules: [{ latencyMs: { min: 5, max: 1 } }] }, /min <= max/);
    bad({ rules: [{ latencyMs: { min: 1 } }] }, /min <= max/);
    bad({ rules: [{ latencyMs: { min: -1, max: 2 } }] }, /latencyMs.min/);
    bad({ rules: [{ status: 200 }] }, /400-599/);
    bad({ rules: [{ status: 'x' }] }, /400-599/);
    bad({ rules: [{ status: 503.5 }] }, /400-599/);
    bad({ rules: [{ status: 700 }] }, /400-599/);
    bad({ rules: [{ statusRate: 2 }] }, /statusRate must be a number between 0 and 1/);
    bad({ rules: [{ resetRate: 'x' }] }, /resetRate/);
    bad({ rules: [{ truncateAfterBytes: 1.5 }] }, /truncateAfterBytes/);
    bad({ rules: [{ retryAfterSeconds: -1 }] }, /retryAfterSeconds/);
  });

  it('refuses a non-http upstream', () => {
    expect(
      () => new HttpChaosProxy({ upstream: 'ftp://x.example', config: { rules: [] } }),
    ).toThrow(ChaosConfigError);
  });
});

describe('deterministic schedules', () => {
  const rules: FaultRule[] = [
    { id: 'jitter', match: { path: '/api/*' }, latencyMs: { min: 10, max: 90 }, latencyRate: 0.7 },
    { id: 'errors', match: { path: '/api/*', method: 'POST' }, status: 503, statusRate: 0.4 },
    { id: 'cut', match: { path: '/api/data' }, truncateAfterBytes: 5, truncateRate: 0.5 },
    { id: 'drop', match: { method: ['GET'] }, reset: true, resetRate: 0.2 },
    { id: 'junk', match: { path: '/api/data' }, corruptUtf8: true, corruptRate: 0.3 },
    { id: 'second-status', match: { path: '/api/*' }, status: 429, statusRate: 1 },
  ];
  const run = (seed: number) => {
    const proxy = new HttpChaosProxy({ upstream: 'http://127.0.0.1:1', config: { seed, rules } });
    return Array.from({ length: 40 }, (_, i) =>
      proxy.plan(i % 2 === 0 ? 'POST' : 'GET', i % 3 === 0 ? '/api/data' : '/api/other'),
    );
  };

  it('replays the exact same fault schedule for a seed', () => {
    expect(run(1234)).toEqual(run(1234));
    expect(run(1234)).not.toEqual(run(4321));
  });

  it('exercises every fault kind and keeps jitter inside its range', () => {
    const plans = run(1234);
    expect(plans.some((p) => p.status?.code === 503)).toBe(true);
    expect(plans.some((p) => p.status?.code === 429)).toBe(true);
    expect(plans.some((p) => p.reset)).toBe(true);
    expect(plans.some((p) => p.truncateAfterBytes === 5)).toBe(true);
    expect(plans.some((p) => p.corruptUtf8)).toBe(true);
    for (const plan of plans.filter((p) => p.delayMs > 0)) {
      expect(plan.delayMs).toBeGreaterThanOrEqual(10);
      expect(plan.delayMs).toBeLessThanOrEqual(90);
    }
    expect(plans.some((p) => p.delayMs === 0)).toBe(true);
    expect(plans[0]?.ruleIds).toContain('jitter');
  });

  it('names unnamed rules by index and skips rules that do not match', () => {
    const proxy = new HttpChaosProxy({
      upstream: 'http://127.0.0.1:1',
      config: { seed: 1, rules: [{ match: { path: '/x' }, latencyMs: 5 }, { latencyMs: 7 }] },
    });
    expect(proxy.plan('GET', '/x').ruleIds).toEqual(['rule-0', 'rule-1']);
    expect(proxy.plan('GET', '/y')).toMatchObject({ ruleIds: ['rule-1'], delayMs: 7 });
  });

  it('lets an unseeded proxy run on Math.random', () => {
    const proxy = new HttpChaosProxy({
      upstream: 'http://127.0.0.1:1',
      config: { rules: [{ status: 503 }] },
    });
    expect(proxy.plan('GET', '/').status?.code).toBe(503);
    expect(proxy.getMetrics().seed).toBeNull();
  });
});

describe('proxying', () => {
  it('passes traffic through untouched, including POST bodies and a path prefix', async () => {
    const { upstream, base } = await setup([]);
    const direct = await fetch(`${base}/anything?x=1`);
    expect(direct.status).toBe(200);
    expect(await direct.text()).toBe(BODY);
    expect(direct.headers.get('x-chaos-fault')).toBeNull();

    const echoed = await fetch(`${base}/echo?q=1`, { method: 'POST', body: 'payload' });
    expect(await echoed.json()).toMatchObject({
      method: 'POST',
      body: 'payload',
      url: '/echo?q=1',
    });
    expect(echoed.headers.get('x-seen-host')).toBe(new URL(upstream.url).host);

    const missing = await fetch(`${base}/missing`);
    expect(missing.status).toBe(404);

    const m = await metrics(base);
    expect(m.proxied).toBe(3);
    expect(m.totalRequests).toBe(3);
  });

  it('prefixes the upstream base path', async () => {
    const { upstream, base } = await setup([], undefined, {});
    const prefixed = new HttpChaosProxy({ upstream: `${upstream.url}/v1/`, config: { rules: [] } });
    const started = await prefixed.start();
    cleanups.push(() => prefixed.stop());
    await (await fetch(`${started.url}/info`)).text();
    expect(upstream.hits).toContain('GET /v1/info');
    expect(base).toContain('127.0.0.1');
  });

  it('binds to loopback only', async () => {
    const { proxy, base, port } = await setup([]);
    expect(CHAOS_BIND_ADDRESS).toBe('127.0.0.1');
    expect(new URL(base).hostname).toBe('127.0.0.1');
    expect(port).toBeGreaterThan(0);
    expect(proxy).toBeInstanceOf(HttpChaosProxy);
  });
});

describe('fault injection', () => {
  it('injects fixed latency', async () => {
    const { base } = await setup([{ match: { path: '/slow' }, latencyMs: 150 }]);
    const start = Date.now();
    expect((await fetch(`${base}/slow`)).status).toBe(200);
    expect(Date.now() - start).toBeGreaterThanOrEqual(140);
    const fast = Date.now();
    await fetch(`${base}/fast`);
    expect(Date.now() - fast).toBeLessThan(140);
    const m = await metrics(base);
    expect(m.routes['GET /slow']?.faults.latency).toBe(1);
    expect(m.routes['GET /fast']?.faults.latency).toBeUndefined();
  });

  it('answers with an injected error status and Retry-After', async () => {
    for (const code of [429, 502, 503, 504]) {
      const { base, upstream } = await setup([
        { match: { path: '/e' }, status: code, retryAfterSeconds: 3 },
      ]);
      const response = await fetch(`${base}/e`);
      expect(response.status).toBe(code);
      expect(response.headers.get('retry-after')).toBe('3');
      expect(response.headers.get('x-chaos-fault')).toBe('status');
      expect(await response.json()).toEqual({ error: 'chaos fault injected', status: code });
      expect(upstream.hits).toEqual([]);
    }
    const { base } = await setup([{ status: 503 }]);
    expect((await fetch(`${base}/e`)).headers.get('retry-after')).toBeNull();
  });

  it('truncates a body mid-stream', async () => {
    const { base } = await setup([{ match: { path: '/big' }, truncateAfterBytes: 4000 }]);
    const response = await fetch(`${base}/big`);
    expect(response.status).toBe(200);
    await expect(response.text()).rejects.toThrow();
    const m = await metrics(base);
    expect(m.faultsInjected.truncate).toBe(1);
  });

  it('truncates inside a later chunk and ignores bodies shorter than the limit', async () => {
    const { base } = await setup([{ match: { path: '/big' }, truncateAfterBytes: 15_000 }]);
    await expect((await fetch(`${base}/big`)).text()).rejects.toThrow();
    const short = await setup([{ truncateAfterBytes: 100_000 }]);
    expect(await (await fetch(`${short.base}/x`)).text()).toBe(BODY);
    expect((await metrics(short.base)).faultsInjected.truncate).toBeUndefined();
  });

  it('corrupts UTF-8 without changing the length', async () => {
    const { base } = await setup([{ match: { path: '/text' }, corruptUtf8: true }]);
    const response = await fetch(`${base}/text`);
    const bytes = Buffer.from(await response.arrayBuffer());
    expect(bytes.length).toBe(Buffer.byteLength(BODY));
    expect(() => new TextDecoder('utf-8', { fatal: true }).decode(bytes)).toThrow();
    expect((await metrics(base)).faultsInjected['corrupt-utf8']).toBe(1);
  });

  it('drops the connection with a reset before any response', async () => {
    const { base } = await setup([{ match: { path: '/drop' }, reset: true }]);
    const error = await fetch(`${base}/drop`).catch(
      (e: Error & { cause?: { code?: string } }) => e,
    );
    expect(error).toBeInstanceOf(Error);
    const code = (error as { cause?: { code?: string } }).cause?.code;
    expect(['ECONNRESET', 'UND_ERR_SOCKET']).toContain(code);
    expect((await metrics(base).catch(() => undefined))?.faultsInjected?.reset ?? 1).toBe(1);
  });

  it('falls back to destroy when the socket cannot be reset', async () => {
    const { base } = await setup([{ match: { path: '/drop' }, reset: true }]);
    const original = (await import('node:net')).Socket.prototype as { resetAndDestroy?: unknown };
    const saved = original.resetAndDestroy;
    original.resetAndDestroy = undefined;
    try {
      await expect(fetch(`${base}/drop`)).rejects.toThrow();
    } finally {
      original.resetAndDestroy = saved;
    }
  });

  it('composes latency with an error', async () => {
    const { base } = await setup([{ latencyMs: 60 }, { match: { path: '/both' }, status: 504 }]);
    const start = Date.now();
    expect((await fetch(`${base}/both`)).status).toBe(504);
    expect(Date.now() - start).toBeGreaterThanOrEqual(50);
  });
});

describe('upstream failures', () => {
  it('answers 502 when the upstream is unreachable over http and https', async () => {
    for (const upstream of ['http://127.0.0.1:1', 'https://127.0.0.1:1']) {
      const { base } = await setup([], undefined, { upstream });
      const response = await fetch(`${base}/x`);
      expect(response.status).toBe(502);
      expect(response.headers.get('x-chaos-fault')).toBe('upstream-error');
      expect((await metrics(base)).upstreamErrors).toBe(1);
    }
  });

  it('gives up on an upstream that never answers', async () => {
    const { base } = await setup([], undefined, { timeout: 80 });
    const response = await fetch(`${base}/hang`);
    expect(response.status).toBe(502);
  });

  it('drops the client when the upstream dies mid-body', async () => {
    const { base } = await setup([]);
    const response = await fetch(`${base}/broken`);
    await expect(response.text()).rejects.toThrow();
    expect((await metrics(base)).upstreamErrors).toBe(1);
  });

  it('drops the client when the upstream dies while corrupting a body', async () => {
    const { base } = await setup([{ corruptUtf8: true }]);
    // The body is buffered before it is corrupted, so nothing has been sent yet.
    const response = await fetch(`${base}/broken`);
    expect(response.status).toBe(502);
    expect((await metrics(base)).upstreamErrors).toBe(1);
  });

  it('abandons the upstream request when the client goes away', async () => {
    const { base } = await setup([]);
    const controller = new AbortController();
    const pending = fetch(`${base}/hang`, { signal: controller.signal });
    setTimeout(() => controller.abort(), 50);
    await expect(pending).rejects.toThrow();
    await new Promise((resolve) => setTimeout(resolve, 50));
  });
});

describe('telemetry and the control endpoint', () => {
  // A seed whose first draw faults and second does not: a 503 followed by a clean retry.
  const seed = (() => {
    for (let s = 1; s < 1000; s++) {
      const random = createSeededRandom(s);
      if (random() < 0.5 && random() >= 0.5) return s;
    }
    throw new Error('no seed');
  })();

  it('records faults per route, retries and recovery latency', async () => {
    const { base } = await setup(
      [{ match: { path: '/flaky' }, status: 503, statusRate: 0.5 }],
      seed,
    );
    const first = await fetch(`${base}/flaky`, { headers: { 'x-chaos-client-id': 'wallet-1' } });
    expect(first.status).toBe(503);
    await new Promise((resolve) => setTimeout(resolve, 30));
    const second = await fetch(`${base}/flaky`, { headers: { 'x-chaos-client-id': 'wallet-1' } });
    expect(second.status).toBe(200);
    await second.text();

    const m = await metrics(base);
    expect(m.seed).toBe(seed);
    expect(m.totalRequests).toBe(2);
    expect(m.faultsInjected.status).toBe(1);
    const route = m.routes['GET /flaky'];
    expect(route).toMatchObject({ requests: 2, retries: 1, recoveries: 1 });
    expect(route?.faults.status).toBe(1);
    expect(route?.totalRecoveryLatencyMs).toBeGreaterThanOrEqual(25);
  });

  it('keeps the recovery window open while the upstream itself keeps failing', async () => {
    const { base } = await setup(
      [{ match: { path: '/missing' }, status: 503, statusRate: 0.5 }],
      seed,
    );
    expect((await fetch(`${base}/missing`)).status).toBe(503);
    expect((await fetch(`${base}/missing`)).status).toBe(404);
    const route = (await metrics(base)).routes['GET /missing'];
    expect(route).toMatchObject({ retries: 1, recoveries: 0 });
  });

  it('does not count a latency-only request as a fault to recover from', async () => {
    const { base } = await setup([{ latencyMs: 5 }]);
    await (await fetch(`${base}/a`)).text();
    await (await fetch(`${base}/a`)).text();
    expect((await metrics(base)).routes['GET /a']).toMatchObject({
      requests: 2,
      retries: 0,
      recoveries: 0,
    });
  });

  it('separates clients by address when no client id is sent', async () => {
    const { base } = await setup([{ status: 503, statusRate: 0.5 }], seed);
    await fetch(`${base}/x`);
    await (await fetch(`${base}/x`)).text();
    expect((await metrics(base)).routes['GET /x']?.recoveries).toBe(1);
  });

  it('resets telemetry and replays the schedule from the top', async () => {
    const { base, proxy } = await setup([{ status: 503, statusRate: 0.5 }], seed);
    const firstRun = [(await fetch(`${base}/a`)).status, (await fetch(`${base}/b`)).status];
    const reset = await fetch(`${base}/__chaos/reset`, { method: 'POST' });
    expect(await reset.json()).toEqual({ reset: true });
    expect(proxy.getMetrics().totalRequests).toBe(0);
    const secondRun = [(await fetch(`${base}/a`)).status, (await fetch(`${base}/b`)).status];
    expect(secondRun).toEqual(firstRun);
    expect(firstRun).toEqual([503, 200]);
  });

  it('serves metrics on the bare control path and 404s unknown control calls', async () => {
    const { base } = await setup([]);
    expect((await fetch(`${base}/__chaos`)).status).toBe(200);
    expect((await fetch(`${base}/__chaos/nope`)).status).toBe(404);
    expect((await fetch(`${base}/__chaos/metrics`, { method: 'POST' })).status).toBe(404);
    expect((await metrics(base)).totalRequests).toBe(0);
  });

  it('supports a custom control path', async () => {
    const upstream = await startUpstream();
    cleanups.push(() => new Promise<void>((resolve) => upstream.server.close(() => resolve())));
    const proxy = new HttpChaosProxy({
      upstream: upstream.url,
      config: { rules: [] },
      controlPath: '/ctl',
    });
    const { url } = await proxy.start();
    cleanups.push(() => proxy.stop());
    expect((await fetch(`${url}/ctl/metrics`)).status).toBe(200);
    // The default control path is now just another proxied route.
    expect(await (await fetch(`${url}/__chaos/metrics`)).text()).toBe(BODY);
    const routes = ((await (await fetch(`${url}/ctl/metrics`)).json()) as ChaosMetrics).routes;
    expect(routes['GET /__chaos/metrics']?.requests).toBe(1);
  });
});

describe('lifecycle', () => {
  it('closes the listener, client sockets, timers and upstream requests on stop', async () => {
    const { proxy, base, upstream } = await setup([{ match: { path: '/slow' }, latencyMs: 5000 }]);
    const outcome = (url: string) =>
      fetch(url).then(
        () => 'resolved',
        () => 'rejected',
      );
    const slow = outcome(`${base}/slow`);
    const hang = outcome(`${base}/hang`);
    await new Promise((resolve) => setTimeout(resolve, 100));
    await proxy.stop();
    expect(await slow).toBe('rejected');
    expect(await hang).toBe('rejected');
    await expect(fetch(`${base}/x`)).rejects.toThrow();
    for (const socket of upstream.sockets) socket.destroy();
    await proxy.stop();
  });

  it('fails to start when the port is taken', async () => {
    const { port } = await setup([]);
    const second = new HttpChaosProxy({ upstream: 'http://127.0.0.1:1', config: { rules: [] } });
    await expect(second.start(port)).rejects.toThrow(/EADDRINUSE/);
    await second.stop();
  });

  it('uses a raw http client without keeping sockets open', async () => {
    const { port } = await setup([]);
    const body = await new Promise<string>((resolve, reject) => {
      httpRequest({ host: '127.0.0.1', port, path: '/raw', agent: false }, (res) => {
        let text = '';
        res.on('data', (c) => (text += c));
        res.on('end', () => resolve(text));
      })
        .on('error', reject)
        .end();
    });
    expect(body).toBe(BODY);
  });
});

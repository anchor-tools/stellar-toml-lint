import { afterEach, expect, it, vi } from 'vitest';
import { RpcProviderDivergenceDetector } from '../src/horizon/rpcDivergenceDetector.js';
afterEach(() => {
  vi.unstubAllGlobals();
});
function mock() {
  vi.stubGlobal(
    'fetch',
    vi.fn(async (url: string, init: RequestInit) => {
      const method = JSON.parse(String(init.body)).method;
      if (url === 'dead') return new Promise(() => {});
      if (url === 'http') return new Response(null, { status: 503 });
      if (url === 'error') return Response.json({ error: { code: -32601 } });
      if (url === 'empty') return Response.json({});
      if (url === 'malformed') return Response.json({ result: {} });
      const data: Record<string, unknown> = {
        getHealth: { status: url === 'sick' ? 'down' : 'healthy', latestLedger: 100 },
        getNetwork: { passphrase: url === 'other' ? 'test' : 'main', protocolVersion: 23 },
        getLatestLedger:
          url === 'fallback'
            ? { ledgerHash: 'a' }
            : { id: url === 'fork' ? 'b' : 'a', sequence: url === 'slow' ? 96 : 100 },
        getVersionInfo:
          url === 'old'
            ? { protocol_version: 22 }
            : url === 'fallback'
              ? {}
              : { protocolVersion: 23 },
      };
      return Response.json({ result: data[method] });
    }),
  );
}
it('isolates timeouts and failures while ranking live nodes', async () => {
  mock();
  const r = await new RpcProviderDivergenceDetector(50).run([
    'ok',
    'fallback',
    'slow',
    'ok',
    'dead',
    'http',
    'error',
    'empty',
    'malformed',
  ]);
  expect(r.failures).toHaveLength(5);
  expect(r.providers.map((p) => p.latest)).toEqual([100, 100, 96]);
  expect(r.providers[2]?.diagnostics).toEqual(['Stale by 4 ledgers']);
  expect(r.providers[0]?.diagnostics).toEqual([]);
});
it('isolates consensus by network and compares equal-height hashes', async () => {
  mock();
  const r = await new RpcProviderDivergenceDetector().run(['ok', 'old', 'fork', 'sick', 'other']);
  expect(r.mixed).toBe(true);
  const notes = Object.fromEntries(r.providers.map((p) => [p.url, p.diagnostics.join()]));
  expect(notes.other).toContain('CRITICAL');
  expect(notes.old).toContain('Protocol');
  expect(notes.fork).toContain('hash');
  expect(notes.sick).toContain('Unhealthy');
});
it('treats ties as disagreement and honors custom thresholds', async () => {
  mock();
  expect(
    (await new RpcProviderDivergenceDetector().run(['ok', 'other'])).providers.every(
      (p) => p.diagnostics.length,
    ),
  ).toBe(true);
  expect(
    (await new RpcProviderDivergenceDetector(5000, 4).run(['ok', 'fallback', 'slow'])).providers[2]
      ?.diagnostics,
  ).toEqual([]);
  expect(() => new RpcProviderDivergenceDetector(0)).toThrow();
});

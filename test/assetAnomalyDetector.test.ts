import { it, expect, vi, afterEach } from 'vitest';
import { HorizonAssetAnomalyDetector } from '../src/horizon/assetAnomalyDetector.js';
const detector = new HorizonAssetAnomalyDetector();
const currency = { code: 'ABC', issuer: 'issuer', status: 'live', regulated: false };
const record = {
  asset_code: 'ABC',
  asset_issuer: 'issuer',
  balances: {
    authorized: '900719925.4740993',
    authorized_to_maintain_liabilities: '1',
    unauthorized: '0',
  },
  accounts: { authorized: 1, unauthorized: 0, authorized_to_maintain_liabilities: 0 },
  flags: { auth_required: false },
  claimable_balances_amount: '2',
  liquidity_pools_amount: '3',
  contracts_amount: '4',
};
afterEach(() => {
  vi.unstubAllGlobals();
});
it('counts five circulating amounts exactly', async () => {
  vi.stubGlobal(
    'fetch',
    vi.fn().mockResolvedValue(Response.json({ _embedded: { records: [record] } })),
  );
  expect(await detector.run([currency])).toEqual([
    expect.objectContaining({ supply: 9007199354740993n, warnings: [] }),
  ]);
});
it('handles missing assets without conflating server failures', async () => {
  vi.stubGlobal(
    'fetch',
    vi
      .fn()
      .mockResolvedValueOnce(new Response(null, { status: 404 }))
      .mockResolvedValueOnce(Response.json({ _embedded: { records: [] } }))
      .mockResolvedValueOnce(new Response(null, { status: 503 })),
  );
  const rows = await detector.run([{ code: 'XLM', issuer: '' }, currency, currency]);
  expect(rows.map((r) => r.warnings.length)).toEqual([2, 2]);
  await expect(detector.run([currency])).rejects.toThrow('503');
});
it('distinguishes frozen balances, claimable concentration and flag drift', () => {
  const row = detector.analyze(
    { ...currency, regulated: true },
    {
      ...record,
      balances: { ...record.balances, authorized: '0', unauthorized: '20' },
      claimable_balances_amount: '8',
    },
  );
  expect(row.supply).toBe(160000000n);
  expect(row.warnings).toHaveLength(3);
  expect(
    detector.analyze(currency, { ...record, flags: { auth_required: true } }).warnings,
  ).toHaveLength(1);
});
it('rejects excess precision and invalid thresholds', () => {
  expect(() => detector.analyze(currency, { ...record, contracts_amount: '0.00000001' })).toThrow();
  expect(() => new HorizonAssetAnomalyDetector(undefined, 101)).toThrow();
});

import { afterEach, vi, it, expect } from 'vitest';
import { xdr, StrKey } from '@stellar/stellar-base';
import { SorobanEventsPaginationVerifier } from '../src/horizon/sorobanEventsVerifier.js';
const verifier = new SorobanEventsPaginationVerifier('https://rpc.example');
const filter = {
  type: 'contract' as const,
  contractIds: [StrKey.encodeContract(Buffer.alloc(32, 2))],
  topics: [['*', xdr.ScVal.scvVoid().toXDR('base64'), '**']],
};
const windowInfo = { oldestLedger: 5, latestLedger: 100 };
function page(id: string, ledger = 6, cursor = 'a') {
  return {
    oldestLedgerCloseTime: '100',
    latestLedgerCloseTime: '5500',
    events: id ? [{ id, ledger }] : [],
    cursor,
  };
}
function stub(...results: unknown[]) {
  const send = vi.fn(async () => Response.json({ result: results.shift() }));
  vi.stubGlobal('fetch', send);
  return send;
}
afterEach(() => {
  vi.unstubAllGlobals();
});
it('follows opaque cursors without repeating startLedger', async () => {
  const send = stub(windowInfo, page('6-1-1-1'), page('6-1-1-2', 6, 'b'), page(''));
  expect(await verifier.run(filter)).toEqual({ ...windowInfo, hours: 1.5, pages: 3, events: 2 });
  expect(send).toHaveBeenNthCalledWith(
    2,
    expect.anything(),
    expect.objectContaining({ body: expect.stringContaining('"startLedger":5') }),
  );
  expect(send).toHaveBeenNthCalledWith(
    3,
    expect.anything(),
    expect.objectContaining({ body: expect.stringContaining('"cursor":"a"') }),
  );
});
it('checks filter limits and encoding', () => {
  verifier.validate({ type: 'system' });
  for (const patch of [
    { type: 'invalid' as 'system' },
    { contractIds: ['bad'] },
    { contractIds: Array(6).fill(filter.contractIds[0]) },
    { topics: Array(6).fill(['*']) },
    { topics: [[]] },
    { topics: [['**', '*']] },
    { topics: [['AAAAAQ==!']] },
  ])
    expect(() => verifier.validate({ ...filter, ...patch })).toThrow();
});
it.each([4, 101])('rejects ledger %i outside retention', async (n) => {
  stub(windowInfo);
  await expect(verifier.run(filter, n)).rejects.toThrow('5..100');
});
it.each([
  [page('x'), 'Duplicate'],
  [page('y', 5), 'regression'],
  [page('y'), 'cursor'],
  [page('y', 7, ''), 'cursor'],
] as const)('rejects invalid continuity', async (next, error) => {
  stub(windowInfo, page('x'), next);
  await expect(verifier.run(filter)).rejects.toThrow(error);
});
it('stops incomplete scans and reports bad timestamps', async () => {
  stub(windowInfo, page('x'));
  await expect(verifier.run(filter, 5, 1)).rejects.toThrow('limit');
  stub(windowInfo, { ...page(''), latestLedgerCloseTime: '0' });
  await expect(verifier.run(filter)).rejects.toThrow('timestamps');
});
it('preserves RPC codes, transport and malformed response errors', async () => {
  vi.stubGlobal(
    'fetch',
    vi
      .fn()
      .mockResolvedValueOnce(Response.json({ error: { code: -32602, message: 'invalid params' } }))
      .mockResolvedValueOnce(new Response(null, { status: 503 }))
      .mockResolvedValueOnce(Response.json({})),
  );
  for (const message of ['-32602', '503', 'Missing'])
    await expect(verifier.run(filter)).rejects.toThrow(message);
});

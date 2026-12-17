import { describe, it, expect, vi, afterEach } from 'vitest';
import { ReserveBreakdownCalculator } from '../src/horizon/reserveCalculator.js';
const account = {
  account_id: 'test',
  subentry_count: 6,
  num_sponsoring: 2,
  num_sponsored: 1,
  balances: [
    { asset_type: 'native', balance: '10.0000001', selling_liabilities: '1.2' },
    { asset_type: 'credit_alphanum4', balance: '0' },
    { asset_type: 'liquidity_pool_shares', balance: '0' },
  ],
  signers: [{ key: 'test' }, { key: 'other' }],
  data: { a: '1' },
};
const calc = new ReserveBreakdownCalculator();
afterEach(() => {
  vi.unstubAllGlobals();
});
describe('reserves', () => {
  it('counts sponsorship, non-master signers, pools and liabilities exactly', () => {
    expect(calc.calculate(account, 5000000n)).toEqual({
      account: 'test',
      baseAccount: 10000000n,
      trustlines: 5000000n,
      signers: 5000000n,
      offers: 5000000n,
      data: 5000000n,
      pools: 10000000n,
      sponsoring: 10000000n,
      sponsored: -5000000n,
      minimum: 45000000n,
      balance: 100000001n,
      liabilities: 12000000n,
      spendable: 43000001n,
      warnings: [],
    });
  });
  it('flags both limits and accepts absent liabilities', () => {
    expect(
      calc.calculate(
        { ...account, balances: [{ asset_type: 'native', balance: '1' }], subentry_count: 999 },
        5000000n,
      ).warnings,
    ).toHaveLength(2);
    expect(
      new ReserveBreakdownCalculator(undefined, 43000001n).calculate(account, 5000000n).warnings,
    ).toEqual([]);
  });
  it('rejects malformed records', () => {
    for (const patch of [
      { balances: [] },
      { subentry_count: 1 },
      { num_sponsored: -1 },
      { balances: [{ asset_type: 'native', balance: '1.00000001' }] },
    ])
      expect(() => calc.calculate({ ...account, ...patch }, 1n)).toThrow();
  });
  it('loads the current reserve once and checks account identity', async () => {
    const ledger = () =>
      Response.json({ _embedded: { records: [{ base_reserve_in_stroops: 5000000 }] } });
    const get = vi
      .fn()
      .mockResolvedValueOnce(ledger())
      .mockResolvedValueOnce(Response.json(account))
      .mockResolvedValueOnce(ledger())
      .mockResolvedValueOnce(Response.json(account))
      .mockResolvedValueOnce(new Response(null, { status: 503 }));
    vi.stubGlobal('fetch', get);
    expect(await calc.run(['test', 'test'])).toEqual([calc.calculate(account, 5000000n)]);
    await expect(calc.run(['other'])).rejects.toThrow('mismatch');
    await expect(calc.run(['test'])).rejects.toThrow('503');
  });
});

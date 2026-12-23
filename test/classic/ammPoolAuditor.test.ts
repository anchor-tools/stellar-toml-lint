import { Asset, Keypair } from '@stellar/stellar-base';
import { describe, expect, it } from 'vitest';
import {
  AmmLiquidityPoolAuditor,
  computePoolId,
  declaredAssets,
  sortAssets,
  swapOutput,
  type AmmAuditOptions,
  type AmmAuditReport,
} from '../../src/classic/ammPoolAuditor.js';

const issuerA = Keypair.random().publicKey();
const issuerB = Keypair.random().publicKey();
const USD = new Asset('USDC', issuerA);
const EUR = new Asset('EURX', issuerB);
const poolId = computePoolId(USD, EUR);
const toml = {
  CURRENCIES: [
    { code: 'USDC', issuer: issuerA },
    { code: 'EURX', issuer: issuerB, anchor_asset: 'EUR' },
  ],
};
const codes = (r: AmmAuditReport): string[] => r.findings.map((f) => f.code);

function pool(eur = '1000000.0000000', usd = '1000000.0000000', extra: object = {}): object {
  return {
    id: poolId,
    fee_bp: 30,
    total_trustlines: '3',
    total_shares: '900000.0000000',
    reserves: [
      { asset: `EURX:${issuerB}`, amount: eur },
      { asset: `USDC:${issuerA}`, amount: usd },
    ],
    ...extra,
  };
}

function holders(...balances: string[]): object {
  return {
    _embedded: {
      records: balances.map((balance) => ({
        balances: [
          { asset_type: 'native', balance: '5.0000000' },
          { liquidity_pool_id: poolId, balance },
        ],
      })),
    },
  };
}

interface Mock {
  pool?: object | number;
  holders?: object | number;
  flags?: Record<string, object | number>;
}

async function audit(mock: Mock, options: AmmAuditOptions = {}, doc: object = toml) {
  const calls: string[] = [];
  const fetchImpl = (async (input: unknown) => {
    const url = String(input);
    calls.push(url);
    const reply = (body: object | number | undefined): Response =>
      typeof body === 'number'
        ? new Response('{}', { status: body })
        : new Response(JSON.stringify(body));
    if (url.includes('/liquidity_pools/')) return reply(mock.pool ?? 404);
    if (url.includes('?liquidity_pool=')) {
      return reply(mock.holders ?? holders('300000.0000000', '400000.0000000', '200000.0000000'));
    }
    return reply(mock.flags?.[url.split('/').at(-1) as string] ?? { flags: {} });
  }) as typeof fetch;
  const report = await new AmmLiquidityPoolAuditor({
    fetchImpl,
    includeNative: false,
    ...options,
  }).audit(doc as Record<string, unknown>);
  return { report, calls };
}

describe('pool IDs', () => {
  it('match known mainnet pools regardless of argument order', () => {
    const libre = new Asset('LIBRE', 'GAYCCWKECNGDRHYU3UTREBD2XLC3CUQN6FV22TKM4WCQER3IWR7TF5CY');
    const nfium = new Asset('NFIUM', 'GD76B36XOOH432PICDIVEOD4RU7TEFJ5DZVA2C5MW5LKTSCARK45V3DB');
    const id = 'ffffe478b19c0d27c19fecdf36b6b60fefc563e1806109a58b86b4138abd085a';
    expect(computePoolId(libre, nfium)).toBe(id);
    expect(computePoolId(nfium, libre)).toBe(id);
    const aave = new Asset('AAVE', 'GDTGN34MKUEO4BTJET4SX6TCRQ72FS2TPDNFO6JDXXVL4PNBSREHD2D5');
    expect(computePoolId(aave, Asset.native())).toBe(
      'ffff7fe3743b3c63b12e80f22aed5e8799aa986e25fe155a19277b660d547e71',
    );
    expect(sortAssets(aave, Asset.native())[0].isNative()).toBe(true);
  });
});

describe('declaredAssets', () => {
  it('keeps unique classic assets and detects USD pegs', () => {
    const { assets, usdPrices } = declaredAssets({
      CURRENCIES: [
        { code: 'XLM' },
        { code: 'native' },
        { code: 'ABC', issuer: issuerA, anchor_asset: 'USD' },
        { code: 'USD', issuer: issuerA, anchor_asset: 'CAD' },
        { code: 'BAD', issuer: 'nope' },
        { code: 'bad code', issuer: issuerA },
        { code: 'NOISSUER' },
        { issuer: issuerA },
      ],
    });
    expect(assets).toHaveLength(3);
    expect([...usdPrices.keys()]).toEqual([`ABC:${issuerA}`]);
    expect(declaredAssets({}).assets).toEqual([]);
  });
});

describe('AmmLiquidityPoolAuditor', () => {
  it('passes a healthy pool with exact price impact', async () => {
    const { report } = await audit({ pool: pool() });
    expect(report).toMatchObject({ ok: true, pairsChecked: 1, activePools: 1, findings: [] });
    const [result] = report.pools;
    expect(result).toMatchObject({ poolId, k: '100000000000000000000000000', topHolderBps: 4444 });
    expect(result?.priceImpacts.map((p) => p.sizeUsd)).toEqual(['100', '1000', '10000']);
    // 10000 * 0.997 / (1000000 + 9970) of the reserve.
    expect(result?.priceImpacts[2]).toMatchObject({
      amountOut: '9871.5803439',
      priceImpactBps: 99,
      slippageBps: 129,
    });
  });

  it('never lets a swap shrink the constant product', () => {
    for (const amount of [1n, 7n, 1_000n, 10n ** 15n]) {
      const out = swapOutput(amount, 1_000_003n, 999_983n, 30n);
      expect((1_000_003n + amount) * (999_983n - out)).toBeGreaterThanOrEqual(
        1_000_003n * 999_983n,
      );
    }
  });

  it('flags imbalanced pools using both reference prices', async () => {
    const usdPrices = { [`EURX:${issuerB}`]: '1.1' };
    const { report } = await audit({ pool: pool() }, { usdPrices });
    expect(codes(report)).toEqual(['IMBALANCED_RESERVES']);
    expect(report.pools[0]?.priceImpacts).toHaveLength(6);
    const balanced = await audit({ pool: pool('1000000', '1120000') }, { usdPrices });
    expect(codes(balanced.report)).toEqual([]);
    await expect(audit({}, { usdPrices: { native: '0' } })).rejects.toThrow('must be positive');
  });

  it('flags empty pools', async () => {
    const { report } = await audit({
      pool: pool('0.0000000', '0.0000000', { total_shares: '0.0000000' }),
    });
    expect(codes(report)).toEqual(['EMPTY_POOL']);
    expect(report.ok).toBe(false);
  });

  it('flags depleted single-LP pools and heavy price impact', async () => {
    const { report } = await audit({
      pool: pool('50', '50', { total_shares: '50', total_trustlines: '1' }),
    });
    expect(codes(report)).toEqual(['DEPLETED_RESERVES', 'SINGLE_LP', 'HIGH_PRICE_IMPACT']);
  });

  it('flags concentrated shares and tolerates a failed holder lookup', async () => {
    const heavy = await audit({ pool: pool(), holders: holders('100', '890000') });
    expect(codes(heavy.report)).toEqual(['CONCENTRATED_SHARES']);
    const failed = await audit({ pool: pool(), holders: 500 });
    expect(failed.report.findings).toMatchObject([{ code: 'POOL_QUERY_FAILED', severity: 'low' }]);
  });

  it('flags a wrong fee, broken invariant and mismatched pool', async () => {
    const bad = await audit({
      pool: pool(undefined, undefined, { fee_bp: 100, total_shares: '1000001' }),
    });
    expect(codes(bad.report)).toEqual(['NON_CANONICAL_FEE', 'INVARIANT_VIOLATION']);
    const mismatch = await audit({ pool: pool(undefined, undefined, { id: 'other' }) });
    expect(codes(mismatch.report)).toEqual(['POOL_MISMATCH']);
    const swapped = await audit({ pool: pool(undefined, undefined, { reserves: [] }) });
    expect(codes(swapped.report)).toEqual(['POOL_MISMATCH']);
  });

  it('reports issuer restrictions', async () => {
    const one = await audit({
      pool: pool(),
      flags: { [issuerA]: { flags: { auth_required: true, auth_clawback_enabled: true } } },
    });
    expect(codes(one.report)).toEqual(['CLAWBACK_ENABLED', 'AUTH_REQUIRED_RESTRICTED']);
    expect(one.report.findings[1]?.message).toContain('only one side');
    const required = { flags: { auth_required: true } };
    const both = await audit({ pool: pool(), flags: { [issuerA]: required, [issuerB]: required } });
    expect(both.report.findings[0]?.message).toContain('both sides');
    const missing = await audit({ pool: pool(), flags: { [issuerA]: 404, [issuerB]: 500 } });
    expect(codes(missing.report)).toEqual(['ISSUER_QUERY_FAILED', 'ISSUER_QUERY_FAILED']);
  });

  it('distinguishes missing pools from failed queries', async () => {
    const missing = await audit({});
    expect(codes(missing.report)).toEqual(['POOL_NOT_FOUND', 'NO_ACTIVE_POOLS']);
    expect(missing.report.ok).toBe(true);
    const failed = await audit({ pool: 503 });
    expect(codes(failed.report)).toEqual(['POOL_QUERY_FAILED']);
    expect(failed.report.ok).toBe(false);
  });

  it('adds XLM pairs, caches issuers, and caps the pair count', async () => {
    const native = await audit({}, { includeNative: true });
    expect(native.report.pairsChecked).toBe(3);
    const capped = await audit({}, { includeNative: true, maxPairs: 1 });
    expect(codes(capped.report)[0]).toBe('PAIRS_TRUNCATED');

    const id = computePoolId(EUR, Asset.native());
    const xlm = await audit(
      {
        pool: {
          ...pool(),
          id,
          reserves: [
            { asset: 'native', amount: '1000' },
            { asset: `EURX:${issuerB}`, amount: '1000' },
          ],
          total_shares: '1000',
          total_trustlines: '1',
        },
      },
      { includeNative: true },
      { CURRENCIES: [toml.CURRENCIES[1]] },
    );
    expect(codes(xlm.report)).toEqual(['SINGLE_LP', 'NO_USD_REFERENCE']);

    const shared = {
      CURRENCIES: ['AAA', 'BBB'].map((code) => ({ code, issuer: issuerA })),
    };
    const [a, b] = [new Asset('AAA', issuerA), new Asset('BBB', issuerA)];
    const cached = await audit(
      {
        pool: {
          ...pool(),
          id: computePoolId(a, b),
          reserves: [
            { asset: `AAA:${issuerA}`, amount: '1000000' },
            { asset: `BBB:${issuerA}`, amount: '1000000' },
          ],
        },
      },
      {},
      shared,
    );
    expect(cached.calls.filter((url) => url.endsWith(`/accounts/${issuerA}`))).toHaveLength(1);
  });
});

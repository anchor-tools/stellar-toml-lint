import { describe, expect, it } from 'vitest';
import {
  NanoReserveBalanceAuditor,
  auditNanoReserves,
  formatXno,
  nanoReserveRuleIds,
  parseNanoAddress,
  type BalanceProvider,
} from '../../src/protocols/nanoReserveAuditor.js';

const ISSUER = 'GAZ3V7WDE3TADF6UQWU3TAWQPVSW6ZV3NCCW6A7UN6HUDI5WXPMLQDFY';
const GENESIS = 'nano_3t6k35gi95xu6tergt6p69ck76ogmitsa8mnijtpxm9fkcm736xtoncuohr3';
const GENESIS_XRB = 'xrb_3t6k35gi95xu6tergt6p69ck76ogmitsa8mnijtpxm9fkcm736xtoncuohr3';
const BAD_CHECKSUM = `${GENESIS.slice(0, -1)}4`;

const doc = (addresses: unknown[], extra: Record<string, unknown> = {}) => ({
  NETWORK_PASSPHRASE: 'Public Global Stellar Network ; September 2015',
  CURRENCIES: [
    { code: 'USDC', issuer: ISSUER },
    {
      code: 'XNO',
      issuer: ISSUER,
      anchor_asset_type: 'crypto',
      anchor_asset: 'XNO',
      ...extra,
      collateral_addresses: addresses,
    },
  ],
});

const provider =
  (map: Record<string, bigint>): BalanceProvider =>
  async (address) =>
    map[address] ?? 0n;

/** 1 XNO of supply = 10^7 stroops. */
const supply = (stroops: bigint) => async () => stroops;

const rules = (r: { diagnostics: { rule: string }[] }): string[] =>
  r.diagnostics.map((d) => d.rule).sort();

describe('parseNanoAddress', () => {
  it('accepts nano_ and legacy xrb_ addresses with a valid checksum', () => {
    expect(parseNanoAddress(GENESIS)?.prefix).toBe('nano');
    expect(parseNanoAddress(GENESIS_XRB)?.prefix).toBe('xrb');
    expect(parseNanoAddress(GENESIS)?.publicKey).toHaveLength(64);
  });

  it('rejects bad checksums, wrong alphabets and junk', () => {
    for (const bad of [
      BAD_CHECKSUM,
      GENESIS_XRB.slice(0, -1) + '4',
      GENESIS.replace('nano_', 'ban_'),
      'nano_0t6k35gi95xu6tergt6p69ck76ogmitsa8mnijtpxm9fkcm736xtoncuohr3',
      'nano_3t6k35gi95xu6tergt6p69ck76ogmitsa8mnijtpxm9fkcm736xtoncuohr',
      '0OIl',
      '',
      ISSUER,
    ]) {
      expect(parseNanoAddress(bad), bad).toBeUndefined();
    }
  });
});

describe('NanoReserveBalanceAuditor', () => {
  it('registers rule ids', () => {
    expect(nanoReserveRuleIds).toContain('nanoreserve/reserve-deficit');
  });

  it('formats raw units exactly', () => {
    expect(formatXno(10n ** 30n)).toBe(`1.${'0'.repeat(30)}`);
    expect(formatXno(-1n)).toBe(`-0.${'0'.repeat(29)}1`);
  });

  it('validates addresses offline without any lookups', async () => {
    let calls = 0;
    const counting: BalanceProvider = async () => {
      calls++;
      return 0n;
    };
    const r = await auditNanoReserves(doc([GENESIS, 'not-an-address', 7, BAD_CHECKSUM]), fetch, {
      balanceProvider: counting,
    });
    expect(rules(r)).toEqual([
      'nanoreserve/invalid-address',
      'nanoreserve/invalid-address',
      'nanoreserve/invalid-address',
    ]);
    expect(calls).toBe(0);
  });

  it('warns when an XNO asset declares no collateral addresses', async () => {
    const r = await auditNanoReserves(doc([]));
    expect(rules(r)).toEqual(['nanoreserve/no-reserve-addresses']);
  });

  it('passes confirmed reserves that cover the supply', async () => {
    const r = await auditNanoReserves(doc([GENESIS]), fetch, {
      probe: true,
      balanceProvider: provider({ [GENESIS]: 10n ** 30n }),
      supplyProvider: supply(10000000n),
    });
    expect(r.diagnostics).toEqual([]);
    expect(r.reports[0]).toMatchObject({ confirmedRaw: 10n ** 30n, deltaRaw: 0n });
  });

  it('flags a deficit with exact raw-to-stroop math', async () => {
    const r = await auditNanoReserves(doc([GENESIS]), fetch, {
      probe: true,
      balanceProvider: provider({ [GENESIS]: 10n ** 30n - 1n }),
      supplyProvider: supply(10000000n),
    });
    expect(rules(r)).toEqual(['nanoreserve/reserve-deficit']);
    expect(r.reports[0]?.deltaRaw).toBe(-1n);
  });

  it('reports a shortfall in whole XNO', async () => {
    const r = await auditNanoReserves(doc([GENESIS]), fetch, {
      probe: true,
      balanceProvider: provider({ [GENESIS]: 5n * 10n ** 29n }),
      supplyProvider: supply(10000000n),
    });
    const deficit = r.diagnostics.find((d) => d.rule === 'nanoreserve/reserve-deficit');
    expect(deficit?.message).toContain(`0.${'5'.padEnd(30, '0')} XNO`);
  });

  it('skips reconciliation when a lookup fails', async () => {
    const r = await new NanoReserveBalanceAuditor(fetch, {
      probe: true,
      balanceProvider: async () => {
        throw new Error('rpc timeout');
      },
      supplyProvider: supply(10000000n),
    }).audit(doc([GENESIS]));
    expect(rules(r)).toEqual(['nanoreserve/lookup-failed']);
    expect(r.reports[0]?.deltaRaw).toBeUndefined();
  });

  it('reads the node balance and Horizon supply by default', async () => {
    const seen: string[] = [];
    let body: unknown;
    const fetchImpl = (async (url: string, init?: RequestInit) => {
      seen.push(url);
      if (url === 'https://rpc.nano.to') {
        body = JSON.parse(String(init?.body ?? '{}'));
        return new Response(JSON.stringify({ balance: '1000000000000000000000000000000' }));
      }
      return new Response(
        JSON.stringify({
          _embedded: {
            records: [
              {
                balances: {
                  authorized: '0.9000000',
                  authorized_to_maintain_liabilities: '0.0000000',
                  unauthorized: '0.0000000',
                },
                claimable_balances_amount: '0.0500000',
                liquidity_pools_amount: '0.0500000',
                contracts_amount: '0.0000000',
              },
            ],
          },
        }),
      );
    }) as unknown as typeof fetch;
    const r = await auditNanoReserves(doc([GENESIS]), fetchImpl, {
      probe: true,
      nodeUrl: 'https://rpc.nano.to',
    });
    expect(seen[0]).toBe('https://rpc.nano.to');
    expect(body).toEqual({ action: 'account_balance', account: GENESIS });
    expect(seen.at(-1)).toContain('https://horizon.stellar.org/assets?asset_code=XNO');
    expect(r.reports[0]).toMatchObject({
      confirmedRaw: 10n ** 30n,
      supplyStroops: 10000000n,
      deltaRaw: 0n,
    });
  });

  it('honours rule overrides', async () => {
    const r = await auditNanoReserves(doc([]), fetch, {
      rules: { 'nanoreserve/no-reserve-addresses': 'off' },
    });
    expect(r.diagnostics).toEqual([]);
  });
});

import { afterEach, describe, expect, it, vi } from 'vitest';
import { Keypair } from '@stellar/stellar-base';
import {
  AccountMergeSimulator,
  INT64_MAX,
  ZERO_ACCOUNT,
  blackholeReason,
  fetchAccountSnapshot,
  parseAccountSnapshot,
  renderMergeReport,
  simulateAccountMerge,
  toStroops,
  type AccountSnapshot,
} from '../../src/classic/accountMergeSimulator.js';

const key = (n: number) => Keypair.fromRawEd25519Seed(Buffer.alloc(32, n)).publicKey();
const SOURCE = key(1);
const DEST = key(2);
const ISSUER = key(3);

function native() {
  return { asset_type: 'native', balance: '100.0000000' };
}

function account(id: string, overrides: Partial<AccountSnapshot> = {}): AccountSnapshot {
  return {
    account_id: id,
    sequence: '100',
    subentry_count: 0,
    num_sponsoring: 0,
    num_sponsored: 0,
    flags: {},
    balances: [native()],
    data: {},
    signers: [{ key: id, weight: 1 }],
    ...overrides,
  };
}

const usdc = (balance: string) => ({
  asset_type: 'credit_alphanum4',
  asset_code: 'USDC',
  asset_issuer: ISSUER,
  balance,
});

const run = (
  source: AccountSnapshot,
  destination: AccountSnapshot | null = account(DEST),
  extra = {},
) =>
  simulateAccountMerge({
    source,
    destination,
    destinationId: destination === null ? DEST : destination.account_id,
    ledgerSequence: 1000,
    ...extra,
  });

const codes = (r: ReturnType<typeof run>) => r.blockers.map((b) => `${b.id}:${b.code}`);
const operations = (r: ReturnType<typeof run>) => r.plan.map((s) => s.operation);

describe('a clean account', () => {
  it('can be merged as is, with no plan', () => {
    const report = run(account(SOURCE));
    expect(report.mergeable).toBe(true);
    expect(report.unfixable).toBe(false);
    expect(report.blockers).toEqual([]);
    expect(report.plan).toEqual([]);
    expect(report.source).toBe(SOURCE);
    expect(report.destination).toBe(DEST);
  });
});

describe('destination checks', () => {
  it('rejects merging an account into itself with op_malformed', () => {
    const report = run(account(SOURCE), account(SOURCE));
    expect(codes(report)).toEqual(['self-merge:op_malformed']);
    expect(report.unfixable).toBe(true);
    expect(operations(report)).not.toContain('AccountMerge');
  });

  it('reports a missing destination as op_no_account and plans its creation first', () => {
    const report = run(account(SOURCE), null);
    expect(codes(report)).toEqual(['destination-missing:op_no_account']);
    expect(report.unfixable).toBe(false);
    expect(operations(report)).toEqual(['CreateAccount', 'AccountMerge']);
    expect(report.plan[0]?.params.destination).toBe(DEST);
    expect(report.plan[0]?.signer).toMatch(/other than the source/);
  });

  it('refuses a destination whose signers all have weight 0', () => {
    const dest = account(DEST, { signers: [{ key: DEST, weight: 0 }] });
    const report = run(account(SOURCE), dest);
    expect(codes(report)).toEqual(['destination-blackholed:policy']);
    expect(report.blockers[0]?.message).toMatch(/weight 0/);
    expect(report.unfixable).toBe(true);
  });

  it('refuses a destination whose signers cannot reach the medium threshold', () => {
    const dest = account(DEST, {
      signers: [{ key: DEST, weight: 1 }],
      thresholds: { low_threshold: 0, med_threshold: 2, high_threshold: 2 },
    });
    expect(blackholeReason(dest)).toMatch(/below the medium threshold 2/);
    expect(codes(run(account(SOURCE), dest))).toEqual(['destination-blackholed:policy']);
  });

  it('refuses the all-zero account', () => {
    expect(blackholeReason(account(ZERO_ACCOUNT))).toMatch(/all-zero/);
  });

  it('accepts a destination that has no signer information', () => {
    const dest = account(DEST);
    delete dest.signers;
    expect(blackholeReason(dest)).toBeUndefined();
    expect(run(account(SOURCE), dest).mergeable).toBe(true);
  });

  it('reports op_dest_full when the merged balance would overflow the destination', () => {
    const full = account(DEST, {
      balances: [{ asset_type: 'native', balance: '922337203685.4775807' }],
    });
    expect(codes(run(account(SOURCE), full))).toEqual(['destination-full:op_dest_full']);
    // Buying liabilities shrink the room, too.
    const liabilities = account(DEST, {
      balances: [
        { asset_type: 'native', balance: '922337203680.0000000', buying_liabilities: '10.0000000' },
      ],
    });
    expect(codes(run(account(SOURCE), liabilities))).toEqual(['destination-full:op_dest_full']);
  });
});

describe('source flags and sequence number', () => {
  it('reports AUTH_IMMUTABLE as op_immutable_set and cannot be fixed', () => {
    const report = run(account(SOURCE, { flags: { auth_immutable: true } }));
    expect(codes(report)).toEqual(['immutable:op_immutable_set']);
    expect(report.unfixable).toBe(true);
    expect(report.mergeable).toBe(false);
    expect(operations(report)).not.toContain('AccountMerge');
  });

  it('reports op_seqnum_too_far from the ledger sequence, and plans a wait', () => {
    const tooFar = (1000n << 32n).toString();
    const report = run(account(SOURCE, { sequence: tooFar }));
    expect(codes(report)).toEqual(['sequence-too-far:op_seqnum_too_far']);
    expect(report.plan[0]?.operation).toBe('Wait');
    expect(report.plan[0]?.params.untilLedger).toBe('1001');
    // One below the boundary is fine.
    const below = ((1000n << 32n) - 1n).toString();
    expect(run(account(SOURCE, { sequence: below })).blockers).toEqual([]);
  });

  it('says so when the ledger sequence was not given', () => {
    const report = simulateAccountMerge({
      source: account(SOURCE),
      destination: account(DEST),
      destinationId: DEST,
    });
    expect(report.warnings.map((w) => w.id)).toContain('sequence-not-checked');
    expect(report.mergeable).toBe(true);
  });
});

describe('sub-entry blockers', () => {
  it('names a trustline that still holds a balance, and plans payment before removal', () => {
    const source = account(SOURCE, { subentry_count: 1, balances: [native(), usdc('5.0000000')] });
    const report = run(source);
    expect(codes(report)).toEqual(['trustlines-nonzero:op_has_sub_entries']);
    expect(operations(report)).toEqual(['Payment', 'ChangeTrust', 'AccountMerge']);
    expect(report.plan.map((s) => s.order)).toEqual([1, 2, 3]);
    expect(report.plan[0]?.params).toMatchObject({ amount: '5.0000000', destination: ISSUER });
    expect(report.plan[1]?.params).toMatchObject({ limit: '0' });
  });

  it('plans only the removal of an empty trustline', () => {
    const source = account(SOURCE, { subentry_count: 1, balances: [native(), usdc('0.0000000')] });
    const report = run(source);
    expect(codes(report)).toEqual(['trustlines-zero:op_has_sub_entries']);
    expect(operations(report)).toEqual(['ChangeTrust', 'AccountMerge']);
  });

  it('plans a pool withdrawal before removing the two-entry pool share trustline', () => {
    const source = account(SOURCE, {
      subentry_count: 2,
      balances: [
        native(),
        {
          asset_type: 'liquidity_pool_shares',
          liquidity_pool_id: 'ab'.repeat(32),
          balance: '3.0000000',
        },
      ],
    });
    const report = run(source);
    expect(codes(report)).toEqual(['liquidity-pool-shares:op_has_sub_entries']);
    expect(operations(report)).toEqual(['LiquidityPoolWithdraw', 'ChangeTrust', 'AccountMerge']);
    expect(report.breakdown.poolShares).toBe(1);
  });

  it('cancels listed offers in numeric id order', () => {
    const offer = (id: string) => ({
      id,
      selling: { asset_type: 'native' },
      buying: { asset_type: 'credit_alphanum4', asset_code: 'USDC', asset_issuer: ISSUER },
    });
    const source = account(SOURCE, {
      subentry_count: 3,
      offers: [offer('100'), offer('9'), offer('10')],
    });
    const report = run(source);
    expect(codes(report)).toEqual(['offers:op_has_sub_entries']);
    expect(report.plan.slice(0, 3).map((s) => s.params.offerId)).toEqual(['9', '10', '100']);
    expect(report.plan[0]?.params).toMatchObject({ amount: '0', selling: 'native' });
    expect(report.warnings).toEqual([]);
  });

  it('derives the number of offers when they are not listed, and warns', () => {
    const report = run(account(SOURCE, { subentry_count: 2 }));
    expect(report.breakdown.offers).toBe(2);
    expect(report.warnings.map((w) => w.id)).toEqual(['subentry-count-mismatch']);
    expect(report.plan[0]).toMatchObject({ operation: 'ManageSellOffer', params: { offers: 2 } });
  });

  it('deletes data entries in key order with a null value', () => {
    const source = account(SOURCE, { subentry_count: 2, data: { zeta: 'eg==', alpha: 'YQ==' } });
    const report = run(source);
    expect(codes(report)).toEqual(['data-entries:op_has_sub_entries']);
    expect(report.plan.slice(0, 2).map((s) => s.params)).toEqual([
      { name: 'alpha', value: null },
      { name: 'zeta', value: null },
    ]);
  });

  it('removes each extra signer with the matching key form, ignoring the master key', () => {
    const preAuth = `T${'A'.repeat(55)}`;
    const hash = `X${'B'.repeat(55)}`;
    const extra = key(9);
    const report = run(
      account(SOURCE, {
        subentry_count: 3,
        signers: [
          { key: SOURCE, weight: 1 },
          { key: hash, weight: 1 },
          { key: extra, weight: 1 },
          { key: preAuth, weight: 1 },
        ],
      }),
    );
    expect(codes(report)).toEqual(['signers:op_has_sub_entries']);
    expect(report.plan.slice(0, 3).map((s) => s.params)).toEqual([
      { ed25519PublicKey: extra, weight: 0 },
      { preAuthTx: preAuth, weight: 0 },
      { sha256Hash: hash, weight: 0 },
    ]);
  });

  it('maps a signed-payload signer', () => {
    const payload = `P${'C'.repeat(60)}`;
    const report = run(
      account(SOURCE, {
        subentry_count: 1,
        signers: [
          { key: SOURCE, weight: 1 },
          { key: payload, weight: 1 },
        ],
      }),
    );
    expect(report.plan[0]?.params).toMatchObject({ ed25519SignedPayload: payload });
  });

  it('flags sub-entries that the snapshot cannot account for', () => {
    const report = run(account(SOURCE, { subentry_count: 2, offers: [] }));
    expect(codes(report)).toEqual(['unknown-subentries:op_has_sub_entries']);
    expect(report.unfixable).toBe(true);
    expect(report.warnings.map((w) => w.id)).toContain('subentry-count-mismatch');
    expect(report.warnings[0]?.message).toMatch(/incomplete or out of date/);
  });

  it('orders the plan: offers, pools, payments, trustlines, data, signers, merge', () => {
    const source = account(SOURCE, {
      subentry_count: 6,
      balances: [
        native(),
        usdc('1.0000000'),
        {
          asset_type: 'liquidity_pool_shares',
          liquidity_pool_id: 'cd'.repeat(32),
          balance: '1.0000000',
        },
      ],
      offers: [{ id: '1', selling: { asset_type: 'native' }, buying: { asset_type: 'native' } }],
      data: { k: 'dg==' },
      signers: [
        { key: SOURCE, weight: 1 },
        { key: key(7), weight: 1 },
      ],
    });
    const report = run(source);
    expect(operations(report)).toEqual([
      'ManageSellOffer',
      'LiquidityPoolWithdraw',
      'Payment',
      'ChangeTrust',
      'ChangeTrust',
      'ManageData',
      'SetOptions',
      'AccountMerge',
    ]);
    expect(report.plan.at(-1)?.clears).toEqual(report.blockers.map((b) => b.id));
    expect(report.warnings).toEqual([]);
  });
});

describe('sponsorship blockers', () => {
  it('names claimable balances sponsored by the source before the other entries', () => {
    const report = run(
      account(SOURCE, {
        num_sponsoring: 3,
        sponsored_claimable_balances: ['00000000bb', '00000000aa'],
      }),
    );
    expect(codes(report)).toEqual(['sponsoring:op_is_sponsor']);
    expect(report.blockers[0]?.message).toMatch(/2 of them claimable balance/);
    expect(operations(report)).toEqual([
      'ClaimClaimableBalance',
      'ClaimClaimableBalance',
      'RevokeSponsorship',
      'AccountMerge',
    ]);
    expect(report.plan.slice(0, 2).map((s) => s.params.balanceId)).toEqual([
      '00000000aa',
      '00000000bb',
    ]);
    expect(report.plan[0]?.signer).toMatch(/claimant/);
    expect(report.plan[2]?.params).toEqual({ entries: 1 });
  });

  it('plans only a revocation when no claimable balance is involved', () => {
    const report = run(account(SOURCE, { num_sponsoring: 1 }));
    expect(report.blockers[0]?.message).toMatch(/1 ledger entry for other accounts/);
    expect(operations(report)).toEqual(['RevokeSponsorship', 'AccountMerge']);
  });

  it('plans no revocation when claimable balances are all that is sponsored', () => {
    const report = run(
      account(SOURCE, { num_sponsoring: 1, sponsored_claimable_balances: ['00ab'] }),
    );
    expect(operations(report)).toEqual(['ClaimClaimableBalance', 'AccountMerge']);
  });

  it('only warns about entries that are sponsored by others', () => {
    const report = run(account(SOURCE, { num_sponsored: 2 }));
    expect(report.mergeable).toBe(true);
    expect(report.warnings.map((w) => w.id)).toEqual(['sponsored-entries']);
  });
});

describe('determinism and rendering', () => {
  it('gives the same report whatever order the input lists are in', () => {
    const eurc = { ...usdc('0.0000000'), asset_code: 'EURC' };
    const base = {
      subentry_count: 4,
      balances: [native(), usdc('2.0000000'), eurc],
      data: { b: 'Yg==', a: 'YQ==' },
    };
    const shuffled = {
      ...base,
      balances: [eurc, usdc('2.0000000'), native()],
      data: { a: 'YQ==', b: 'Yg==' },
    };
    const first = run(account(SOURCE, base));
    expect(run(account(SOURCE, shuffled))).toEqual(first);
    expect(run(account(SOURCE, base))).toEqual(first);
    expect(JSON.stringify(first)).not.toMatch(/undefined/);
  });

  it('renders the verdict, blockers with codes, warnings and the plan', () => {
    const fixable = renderMergeReport(
      run(
        account(SOURCE, {
          subentry_count: 1,
          num_sponsored: 1,
          balances: [native(), usdc('1.0000000')],
        }),
      ),
    );
    expect(fixable).toContain(`AccountMerge simulation: ${SOURCE} -> ${DEST}`);
    expect(fixable).toContain('NOT mergeable yet');
    expect(fixable).toContain('[op_has_sub_entries]');
    expect(fixable).toContain('Warnings:');
    expect(fixable).toMatch(/ 1\. Payment: /);
    expect(fixable).toMatch(/ 3\. AccountMerge: /);

    expect(renderMergeReport(run(account(SOURCE)))).toContain('mergeable now');

    const hopeless = renderMergeReport(run(account(SOURCE, { flags: { auth_immutable: true } })));
    expect(hopeless).toContain('cannot be cleared by any operation');
    expect(hopeless).toContain('(cannot be fixed)');

    const signed = renderMergeReport(
      run(account(SOURCE, { num_sponsoring: 1, sponsored_claimable_balances: ['00ab'] })),
    );
    expect(signed).toContain('(signed by a claimant of the balance)');
  });
});

describe('toStroops', () => {
  it('parses Horizon amounts exactly', () => {
    expect(toStroops('1')).toBe(10_000_000n);
    expect(toStroops('922337203685.4775807')).toBe(INT64_MAX);
    expect(toStroops(undefined)).toBe(0n);
    expect(() => toStroops('1.12345678')).toThrow(/Invalid Horizon amount/);
    expect(() => toStroops('-1')).toThrow(/Invalid Horizon amount/);
  });
});

describe('parseAccountSnapshot', () => {
  const valid = () => ({ ...account(SOURCE) }) as Record<string, unknown>;

  it('accepts a Horizon account and reads id as account_id', () => {
    const { account_id, ...rest } = valid();
    const parsed = parseAccountSnapshot({ ...rest, id: account_id });
    expect(parsed.account_id).toBe(SOURCE);
  });

  it.each([
    [null, /expected a Horizon account object/],
    [[], /expected a Horizon account object/],
    [{ ...valid(), account_id: 'nope' }, /valid G\.\.\. account id/],
    [{ ...valid(), subentry_count: -1 }, /subentry_count/],
    [{ ...valid(), subentry_count: 1.5 }, /subentry_count/],
    [{ ...valid(), balances: {} }, /balances must be an array/],
    [{ ...valid(), balances: [{ asset_type: 'native' }] }, /balances\[0\]\.balance/],
    [
      { ...valid(), balances: [{ asset_type: 'native', balance: 'ten' }] },
      /Invalid Horizon amount/,
    ],
    [{ ...valid(), num_sponsoring: -2 }, /num_sponsoring/],
    [{ ...valid(), num_sponsored: 'x' }, /num_sponsored/],
    [{ ...valid(), sequence: '12a' }, /sequence must be a decimal integer/],
    [{ ...valid(), signers: {} }, /signers must be an array/],
    [{ ...valid(), data: [] }, /data must be an object/],
    [{ ...valid(), offers: 'x' }, /offers must be an array/],
  ])('rejects %j', (input, message) => {
    expect(() => parseAccountSnapshot(input, 'test')).toThrow(message);
  });

  it('reads offers from the array form and from a Horizon page', () => {
    const offer = { id: '1', selling: { asset_type: 'native' }, buying: { asset_type: 'native' } };
    expect(parseAccountSnapshot({ ...valid(), offers: [offer] }).offers).toEqual([offer]);
    expect(
      parseAccountSnapshot({ ...valid(), offers: { _embedded: { records: [offer] } } }).offers,
    ).toEqual([offer]);
  });
});

describe('fetchAccountSnapshot', () => {
  const json = (body: unknown, status = 200) =>
    new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });

  function fakeHorizon(routes: Record<string, unknown>) {
    const calls: string[] = [];
    const fetcher = (async (input: URL | string) => {
      const url = new URL(String(input));
      const path = url.pathname + url.search;
      calls.push(path);
      const hit = routes[path];
      if (typeof hit === 'number') return json({}, hit);
      if (hit === undefined) return json({}, 404);
      return json(hit);
    }) as unknown as typeof fetch;
    return { fetcher, calls };
  }

  it('returns null for an account that does not exist', async () => {
    const { fetcher } = fakeHorizon({});
    expect(await fetchAccountSnapshot(SOURCE, { fetch: fetcher })).toBeNull();
  });

  it('reads the account, its offers across pages, and sponsored claimable balances', async () => {
    const page = (records: unknown[], next?: string) => ({
      _embedded: { records },
      ...(next !== undefined ? { _links: { next: { href: `https://horizon.test${next}` } } } : {}),
    });
    const { fetcher, calls } = fakeHorizon({
      [`/accounts/${SOURCE}`]: account(SOURCE, { num_sponsoring: 1, subentry_count: 2 }),
      [`/accounts/${SOURCE}/offers?limit=200`]: page(
        [{ id: '1' }],
        `/accounts/${SOURCE}/offers?cursor=1&limit=200`,
      ),
      [`/accounts/${SOURCE}/offers?cursor=1&limit=200`]: page([{ id: '2' }]),
      [`/claimable_balances?sponsor=${SOURCE}&limit=200`]: page([{ id: '00ab' }, { id: 7 }]),
    });
    const snapshot = await fetchAccountSnapshot(SOURCE, {
      horizonUrl: 'https://horizon.test',
      fetch: fetcher,
    });
    expect(snapshot?.offers?.map((o) => o.id)).toEqual(['1', '2']);
    expect(snapshot?.sponsored_claimable_balances).toEqual(['00ab']);
    expect(calls).toHaveLength(4);
  });

  it('does not ask for claimable balances when nothing is sponsored', async () => {
    const { fetcher, calls } = fakeHorizon({
      [`/accounts/${SOURCE}`]: account(SOURCE),
      [`/accounts/${SOURCE}/offers?limit=200`]: { _embedded: { records: [] } },
    });
    const snapshot = await fetchAccountSnapshot(SOURCE, { fetch: fetcher });
    expect(snapshot?.offers).toEqual([]);
    expect(snapshot?.sponsored_claimable_balances).toBeUndefined();
    expect(calls.some((c) => c.startsWith('/claimable_balances'))).toBe(false);
  });

  it('stops following pages after the page limit', async () => {
    const loop = {
      _embedded: { records: [{ id: '1' }] },
      _links: { next: { href: `/accounts/${SOURCE}/offers?limit=200` } },
    };
    const { fetcher, calls } = fakeHorizon({
      [`/accounts/${SOURCE}`]: account(SOURCE),
      [`/accounts/${SOURCE}/offers?limit=200`]: loop,
    });
    await fetchAccountSnapshot(SOURCE, { fetch: fetcher, maxPages: 3 });
    expect(calls.filter((c) => c.includes('/offers'))).toHaveLength(3);
  });

  it('turns a server error into a message', async () => {
    const { fetcher } = fakeHorizon({ [`/accounts/${SOURCE}`]: 503 });
    await expect(fetchAccountSnapshot(SOURCE, { fetch: fetcher })).rejects.toThrow(/HTTP 503/);
  });

  it('refuses a bad account id and a non-http Horizon URL', async () => {
    await expect(fetchAccountSnapshot('nope')).rejects.toThrow(/not a valid G/);
    await expect(fetchAccountSnapshot(SOURCE, { horizonUrl: 'ftp://x' })).rejects.toThrow(
      /http\(s\)/,
    );
  });

  it('keeps the path of a Horizon URL that has one', async () => {
    const { fetcher, calls } = fakeHorizon({});
    await fetchAccountSnapshot(SOURCE, {
      horizonUrl: 'https://gateway.test/horizon',
      fetch: fetcher,
    });
    expect(calls[0]).toBe(`/horizon/accounts/${SOURCE}`);
  });
});

describe('AccountMergeSimulator.run', () => {
  const simulator = new AccountMergeSimulator();

  it('audits two snapshots without touching the network', async () => {
    const report = await simulator.run({
      source: SOURCE,
      destination: DEST,
      sourceSnapshot: account(SOURCE),
      destinationSnapshot: account(DEST),
      ledgerSequence: 1000n,
    });
    expect(report.mergeable).toBe(true);
  });

  it('treats a null destination snapshot as a missing account', async () => {
    const report = await simulator.run({
      source: SOURCE,
      destination: DEST,
      sourceSnapshot: account(SOURCE),
      destinationSnapshot: null,
    });
    expect(report.blockers[0]?.code).toBe('op_no_account');
  });

  it('uses the source for a self-merge without asking for the destination', async () => {
    const report = await simulator.run({
      source: SOURCE,
      destination: SOURCE,
      sourceSnapshot: account(SOURCE),
    });
    expect(report.blockers[0]?.code).toBe('op_malformed');
  });

  it('rejects invalid ids and snapshots that belong to another account', async () => {
    await expect(simulator.run({ source: 'x', destination: DEST })).rejects.toThrow(/source "x"/);
    await expect(simulator.run({ source: SOURCE, destination: 'y' })).rejects.toThrow(
      /destination "y"/,
    );
    await expect(
      simulator.run({ source: SOURCE, destination: DEST, sourceSnapshot: account(DEST) }),
    ).rejects.toThrow(/source snapshot is for/);
    await expect(
      simulator.run({
        source: SOURCE,
        destination: DEST,
        sourceSnapshot: account(SOURCE),
        destinationSnapshot: account(SOURCE),
      }),
    ).rejects.toThrow(/destination snapshot is for/);
  });

  it('reads accounts from Horizon when no snapshot is given', async () => {
    const fetcher = (async (input: URL | string) => {
      const path = new URL(String(input)).pathname;
      if (path === `/accounts/${SOURCE}`) return new Response(JSON.stringify(account(SOURCE)));
      if (path === `/accounts/${SOURCE}/offers`) {
        return new Response(JSON.stringify({ _embedded: { records: [] } }));
      }
      return new Response('{}', { status: 404 });
    }) as unknown as typeof fetch;
    const remote = new AccountMergeSimulator({ fetch: fetcher });
    const report = await remote.run({ source: SOURCE, destination: DEST });
    expect(report.blockers.map((b) => b.code)).toEqual(['op_no_account']);
    await expect(remote.run({ source: DEST, destination: SOURCE })).rejects.toThrow(
      /does not exist/,
    );
  });
});

describe('thin snapshots and edge cases', () => {
  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it('warns that the sequence rule was not evaluated when the source has no sequence', () => {
    const source = account(SOURCE);
    delete source.sequence;
    const report = run(source);
    expect(report.warnings.map((w) => w.id)).toEqual(['sequence-not-checked']);
    expect(report.warnings[0]?.message).toMatch(/both the ledger sequence/);
  });

  it('accepts a snapshot with no data, signers, or sponsorship counts', () => {
    const source = account(SOURCE);
    delete source.data;
    delete source.signers;
    delete source.num_sponsoring;
    delete source.num_sponsored;
    delete source.flags;
    const report = run(source);
    expect(report.mergeable).toBe(true);
    expect(report.breakdown).toMatchObject({ dataEntries: 0, signers: 0 });
  });

  it('labels pool-share and unnamed assets in offers, and orders equal ids stably', () => {
    const offer = (
      id: string,
      selling: Record<string, string>,
      buying: Record<string, string>,
    ) => ({
      id,
      selling: { asset_type: 'native', ...selling },
      buying: { asset_type: 'native', ...buying },
    });
    const report = run(
      account(SOURCE, {
        subentry_count: 3,
        offers: [
          offer('5', { asset_type: 'liquidity_pool_shares' }, { asset_type: 'credit_alphanum4' }),
          offer('5', {}, {}),
          offer('abc', {}, {}),
        ],
      }),
    );
    const params = report.plan.slice(0, 3).map((s) => s.params);
    expect(params[0]).toMatchObject({ offerId: '5' });
    expect(params[1]).toMatchObject({ offerId: '5' });
    expect(params.map((p) => p.offerId)).toEqual(['5', '5', 'abc']);
    const labels = report.plan.slice(0, 2).map((s) => [s.params.selling, s.params.buying]);
    expect(labels).toContainEqual(['pool-shares', '?:?']);
  });

  it('tolerates pool shares and trustlines that carry no id or issuer', () => {
    const source = account(SOURCE, {
      subentry_count: 5,
      balances: [
        native(),
        { asset_type: 'liquidity_pool_shares', balance: '1.0000000' },
        { asset_type: 'liquidity_pool_shares', balance: '2.0000000' },
        { asset_type: 'credit_alphanum4', balance: '3.0000000' },
      ],
    });
    const report = run(source);
    const withdraw = report.plan.filter((s) => s.operation === 'LiquidityPoolWithdraw');
    expect(withdraw).toHaveLength(2);
    expect(withdraw[0]?.description).toContain('pool ?');
    expect(withdraw[0]?.params.liquidityPoolId).toBe('');
    const payment = report.plan.find((s) => s.operation === 'Payment');
    expect(payment?.params.destination).toBe('');
    expect(report.plan.filter((s) => s.operation === 'ChangeTrust')[0]?.description).toContain(
      '?:?',
    );
  });

  it('uses plural wording when several entries are sponsored', () => {
    const none = run(account(SOURCE, { num_sponsoring: 3 }));
    expect(none.blockers[0]?.message).toContain('3 ledger entries for other accounts');
    expect(none.plan[0]?.description).toContain('3 other sponsored entries');
    const balances = run(
      account(SOURCE, { num_sponsoring: 2, sponsored_claimable_balances: ['0a', '0b'] }),
    );
    expect(balances.blockers[0]?.message).toContain('2 ledger entries, 2 of them');
  });

  it('falls back to the global fetch when none is given', async () => {
    const fetcher = vi.fn(async (input: URL | string) => {
      const path = new URL(String(input)).pathname;
      if (path === `/accounts/${SOURCE}`) {
        const bare = account(SOURCE) as unknown as Record<string, unknown>;
        delete bare.num_sponsoring;
        return new Response(JSON.stringify(bare));
      }
      return new Response(JSON.stringify({ _embedded: { records: [] } }));
    });
    vi.stubGlobal('fetch', fetcher);
    const snapshot = await fetchAccountSnapshot(SOURCE, { horizonUrl: 'https://horizon.test/' });
    expect(snapshot?.account_id).toBe(SOURCE);
    expect(snapshot?.sponsored_claimable_balances).toBeUndefined();
    expect(String(fetcher.mock.calls[0]?.[0])).toBe(`https://horizon.test/accounts/${SOURCE}`);
  });

  it('reads a record page that has no usable records as empty', async () => {
    const fetcher = (async (input: URL | string) => {
      const path = new URL(String(input)).pathname;
      if (path === `/accounts/${SOURCE}`) return new Response(JSON.stringify(account(SOURCE)));
      return new Response(JSON.stringify({ not: 'a page' }));
    }) as unknown as typeof fetch;
    const snapshot = await fetchAccountSnapshot(SOURCE, { fetch: fetcher });
    expect(snapshot?.offers).toEqual([]);
  });
});

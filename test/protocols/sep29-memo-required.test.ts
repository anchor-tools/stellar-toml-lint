import { describe, expect, it } from 'vitest';
import {
  MEMO_REQUIRED_KEY,
  Sep29MemoRequiredVerifier,
  classifyMemoRequired,
  declaredSep29Accounts,
  manageDataRemediation,
  renderSep29Report,
  sep29RuleIds,
  sep29Rules,
  verifySep29Domain,
  verifySep29MemoRequired,
  withdrawableAssets,
  type Sep29Result,
} from '../../src/protocols/sep29Verifier.js';

const A = 'GCFIRY65OQE7DFP5KLNS2PF2LVZMUZYJX4OZIEQ36N2IQANUB5XVYOJR';
const B = 'GCATS5YOVB6ROX2WUNKGNQ2MP3GMXDMKSG2O4N5CLX3A6W4PZGZZI55U';
const ISSUER = 'GDWUSKGGFDI4FRXK5EBTRECZSVQSSWJHHJOGH6JWG3AUMFFMQ435DIAG';
const MUXED = 'MCFIRY65OQE7DFP5KLNS2PF2LVZMUZYJX4OZIEQ36N2IQANUB5XVYAAAAAAAAAAAFKQTI';
const HORIZON = 'https://horizon.stellar.org';

const b64 = (s: string): string => Buffer.from(s, 'utf8').toString('base64');

/** Horizon account body with the given data map. */
const account = (data: Record<string, string> = {}): unknown => ({ account_id: 'x', data });

type Route = unknown | ((url: string) => Response | Promise<Response>);

/** A fetch that serves JSON per exact URL; anything unrouted is a 404. */
function router(routes: Record<string, Route>): typeof fetch & { calls: string[] } {
  const calls: string[] = [];
  const impl = (async (input: string) => {
    const url = String(input);
    calls.push(url);
    const route = routes[url];
    if (typeof route === 'function') return (route as (u: string) => Response)(url);
    if (route === undefined) return new Response('{}', { status: 404 });
    return new Response(typeof route === 'string' ? route : JSON.stringify(route), {
      status: 200,
    });
  }) as unknown as typeof fetch & { calls: string[] };
  impl.calls = calls;
  return impl;
}

const rules = (r: Sep29Result): string[] => r.diagnostics.map((d) => d.rule).sort();

describe('classifyMemoRequired', () => {
  it('accepts only the base64 of the single character 1', () => {
    expect(classifyMemoRequired('MQ==')).toEqual({ compliant: true, decoded: '1' });
  });

  it.each([
    ['true', 'true'],
    ['yes', 'yes'],
    ['1\n', '1\n'],
    [' 1', ' 1'],
    ['1 ', '1 '],
    ['01', '01'],
  ])('rejects %j even though it reads as "required"', (value, decoded) => {
    expect(classifyMemoRequired(b64(value))).toEqual({ compliant: false, decoded });
  });

  it('rejects a value that is not a string', () => {
    expect(classifyMemoRequired(1)).toEqual({ compliant: false, decoded: '1' });
  });
});

describe('declaredSep29Accounts', () => {
  it('collects ACCOUNTS and currency issuers, including muxed ones', () => {
    const doc = {
      ACCOUNTS: [A, 'not-an-account', MUXED],
      CURRENCIES: [{ code: 'USDC', issuer: ISSUER }, { issuer: B }, 'junk', { code: 'X' }],
    };
    expect(declaredSep29Accounts(doc)).toEqual([
      { id: A, path: 'ACCOUNTS[0]' },
      { id: MUXED, path: 'ACCOUNTS[2]' },
      { id: ISSUER, path: 'CURRENCIES[0].issuer', code: 'USDC' },
      { id: B, path: 'CURRENCIES[1].issuer' },
    ]);
  });

  it('ignores ACCOUNTS and CURRENCIES that are not arrays', () => {
    expect(declaredSep29Accounts({ ACCOUNTS: A, CURRENCIES: {} })).toEqual([]);
  });
});

describe('withdrawableAssets', () => {
  it('returns only assets whose withdraw entry is enabled', () => {
    const info = { withdraw: { USDC: { enabled: true }, EURC: { enabled: false }, X: 'yes' } };
    expect(withdrawableAssets(info)).toEqual(['USDC']);
  });

  it('is empty for an /info without a withdraw map', () => {
    expect(withdrawableAssets(null)).toEqual([]);
    expect(withdrawableAssets({ deposit: {} })).toEqual([]);
  });
});

describe('Sep29MemoRequiredVerifier', () => {
  it('registers rule ids', () => {
    expect(sep29RuleIds).toContain('sep29/memo-required-malformed');
    // The checks run through the verifier, not the per-file lint pass, so a
    // rule's own run() reports nothing.
    for (const rule of sep29Rules) expect(rule.run({} as never)).toBeUndefined();
  });

  it('passes an account whose entry is exactly MQ==', async () => {
    const fetchImpl = router({
      [`${HORIZON}/accounts/${A}`]: account({ [MEMO_REQUIRED_KEY]: 'MQ==' }),
    });
    const r = await verifySep29MemoRequired({ ACCOUNTS: [A] }, fetchImpl);
    expect(r.diagnostics).toEqual([]);
    expect(r.ok).toBe(true);
    expect(r.accounts).toEqual([
      {
        account: A,
        paths: ['ACCOUNTS[0]'],
        status: 'compliant',
        rawValue: 'MQ==',
        decodedValue: '1',
      },
    ]);
  });

  it('warns about a missing entry and says which operation fixes it', async () => {
    const fetchImpl = router({ [`${HORIZON}/accounts/${A}`]: account() });
    const r = await verifySep29MemoRequired({ ACCOUNTS: [A] }, fetchImpl);
    expect(rules(r)).toEqual(['sep29/memo-required-missing']);
    expect(r.diagnostics[0]?.severity).toBe('warning');
    expect(r.diagnostics[0]?.suggestion).toBe(manageDataRemediation(A));
    expect(r.diagnostics[0]?.suggestion).toContain(
      "Operation.manageData({ name: 'config.memo_required', value: '1' })",
    );
    expect(r.ok).toBe(true);
  });

  it('treats an account body without a data map as missing the entry', async () => {
    const fetchImpl = router({ [`${HORIZON}/accounts/${A}`]: { account_id: A } });
    const r = await verifySep29MemoRequired({ ACCOUNTS: [A] }, fetchImpl);
    expect(r.accounts[0]?.status).toBe('missing');
  });

  it.each(['true', 'yes', '1\n', ' 1'])('errors on the boolean-ish value %j', async (value) => {
    const fetchImpl = router({
      [`${HORIZON}/accounts/${A}`]: account({ [MEMO_REQUIRED_KEY]: b64(value) }),
    });
    const r = await verifySep29MemoRequired({ ACCOUNTS: [A] }, fetchImpl);
    expect(rules(r)).toEqual(['sep29/memo-required-malformed']);
    expect(r.diagnostics[0]?.severity).toBe('error');
    expect(r.diagnostics[0]?.message).toContain(JSON.stringify(value));
    expect(r.accounts[0]?.decodedValue).toBe(value);
    expect(r.ok).toBe(false);
  });

  it('exempts muxed accounts without asking Horizon', async () => {
    const fetchImpl = router({});
    const r = await verifySep29MemoRequired({ ACCOUNTS: [MUXED] }, fetchImpl);
    expect(r.diagnostics).toEqual([]);
    expect(r.accounts[0]?.status).toBe('exempt-muxed');
    expect(fetchImpl.calls).toEqual([]);
  });

  it('queries an account declared twice once and lists both paths', async () => {
    const fetchImpl = router({
      [`${HORIZON}/accounts/${A}`]: account({ [MEMO_REQUIRED_KEY]: 'MQ==' }),
    });
    const r = await verifySep29MemoRequired(
      { ACCOUNTS: [A], CURRENCIES: [{ code: 'USDC', issuer: A }] },
      fetchImpl,
    );
    expect(fetchImpl.calls).toEqual([`${HORIZON}/accounts/${A}`]);
    expect(r.accounts[0]?.paths).toEqual(['ACCOUNTS[0]', 'CURRENCIES[0].issuer']);
  });

  it('warns about an account that does not exist', async () => {
    const r = await verifySep29MemoRequired({ ACCOUNTS: [A] }, router({}));
    expect(rules(r)).toEqual(['sep29/account-not-found']);
    expect(r.accounts[0]?.status).toBe('not-found');
  });

  it.each([
    ['an HTTP error', () => new Response('oops', { status: 503 }), 'HTTP 503'],
    ['a body that is not an account', () => new Response('[]', { status: 200 }), 'not an account'],
    [
      'a failed request',
      () => {
        throw new Error('socket hang up');
      },
      'socket hang up',
    ],
  ])('reports Horizon unavailable on %s, never compliant', async (_name, route, detail) => {
    const fetchImpl = router({ [`${HORIZON}/accounts/${A}`]: route });
    const r = await verifySep29MemoRequired({ ACCOUNTS: [A] }, fetchImpl);
    expect(rules(r)).toEqual(['sep29/horizon-unavailable']);
    expect(r.diagnostics[0]?.message).toContain(detail);
    expect(r.accounts[0]?.status).toBe('unreachable');
  });

  it('picks Horizon from NETWORK_PASSPHRASE, or takes one given', async () => {
    const testnet = router({});
    await verifySep29MemoRequired(
      { NETWORK_PASSPHRASE: 'Test SDF Network ; September 2015', ACCOUNTS: [A] },
      testnet,
    );
    expect(testnet.calls).toEqual([`https://horizon-testnet.stellar.org/accounts/${A}`]);

    const custom = router({});
    await verifySep29MemoRequired({ ACCOUNTS: [A] }, custom, {
      horizonUrl: 'https://horizon.example.com/',
    });
    expect(custom.calls).toEqual([`https://horizon.example.com/accounts/${A}`]);
  });

  it('checks nothing for a network it has no Horizon for', async () => {
    const fetchImpl = router({});
    const r = await verifySep29MemoRequired(
      { NETWORK_PASSPHRASE: 'Private Network', ACCOUNTS: [A, MUXED] },
      fetchImpl,
    );
    expect(rules(r)).toEqual(['sep29/horizon-unavailable']);
    expect(r.accounts.map((a) => a.status)).toEqual(['unreachable', 'exempt-muxed']);
    expect(fetchImpl.calls).toEqual([]);
  });

  it('honours rule overrides', async () => {
    const fetchImpl = router({ [`${HORIZON}/accounts/${A}`]: account() });
    const r = await verifySep29MemoRequired({ ACCOUNTS: [A] }, fetchImpl, {
      rules: { 'sep29/memo-required-missing': 'off' },
    });
    expect(r.diagnostics).toEqual([]);
  });
});

describe('Sep29MemoRequiredVerifier /info cross-check', () => {
  const SEP6 = 'https://anchor.example.com/sep6';
  const SEP24 = 'https://anchor.example.com/sep24';
  const withdrawUsdc = { withdraw: { USDC: { enabled: true } } };
  const doc = {
    TRANSFER_SERVER: SEP6,
    TRANSFER_SERVER_SEP0024: SEP24,
    ACCOUNTS: [A],
    CURRENCIES: [{ code: 'USDC', issuer: ISSUER }],
  };

  it('errors when no candidate for a withdrawable asset sets the flag', async () => {
    const fetchImpl = router({
      [`${SEP6}/info`]: withdrawUsdc,
      [`${SEP24}/info`]: { withdraw: {} },
      [`${HORIZON}/accounts/${A}`]: account(),
      [`${HORIZON}/accounts/${ISSUER}`]: account(),
    });
    const r = await verifySep29MemoRequired(doc, fetchImpl);
    expect(r.withdrawAssets).toEqual([
      { server: 'TRANSFER_SERVER', asset: 'USDC', candidates: [A, ISSUER] },
    ]);
    const withdraw = r.diagnostics.find((d) => d.rule === 'sep29/withdraw-account-unflagged');
    expect(withdraw?.severity).toBe('error');
    expect(withdraw?.message).toContain(`${A}, ${ISSUER}`);
    expect(r.ok).toBe(false);
  });

  it('is satisfied by one compliant candidate', async () => {
    const fetchImpl = router({
      [`${SEP6}/info`]: withdrawUsdc,
      [`${SEP24}/info`]: withdrawUsdc,
      [`${HORIZON}/accounts/${A}`]: account({ [MEMO_REQUIRED_KEY]: 'MQ==' }),
      [`${HORIZON}/accounts/${ISSUER}`]: account(),
    });
    const r = await verifySep29MemoRequired(doc, fetchImpl);
    expect(r.withdrawAssets).toHaveLength(2);
    expect(rules(r)).toEqual(['sep29/memo-required-missing']);
    expect(r.ok).toBe(true);
  });

  it('is satisfied by a muxed candidate, which needs no memo', async () => {
    const fetchImpl = router({ [`${SEP6}/info`]: withdrawUsdc });
    const r = await verifySep29MemoRequired(
      { TRANSFER_SERVER: SEP6, ACCOUNTS: [MUXED] },
      fetchImpl,
    );
    expect(r.diagnostics).toEqual([]);
  });

  it('does not conclude anything when Horizon could not answer', async () => {
    const fetchImpl = router({
      [`${SEP6}/info`]: withdrawUsdc,
      [`${HORIZON}/accounts/${A}`]: () => new Response('', { status: 500 }),
    });
    const r = await verifySep29MemoRequired({ TRANSFER_SERVER: SEP6, ACCOUNTS: [A] }, fetchImpl);
    expect(rules(r)).toEqual(['sep29/horizon-unavailable']);
  });

  it('warns when withdrawals are enabled but no account is declared', async () => {
    const fetchImpl = router({ [`${SEP6}/info`]: withdrawUsdc });
    const r = await verifySep29MemoRequired({ TRANSFER_SERVER: SEP6 }, fetchImpl);
    expect(r.diagnostics.map((d) => [d.rule, d.severity])).toEqual([
      ['sep29/withdraw-account-unflagged', 'warning'],
    ]);
  });

  it('only counts an issuer as a candidate for its own asset', async () => {
    const fetchImpl = router({
      [`${SEP6}/info`]: { withdraw: { EURC: { enabled: true } } },
      [`${HORIZON}/accounts/${ISSUER}`]: account({ [MEMO_REQUIRED_KEY]: 'MQ==' }),
    });
    const r = await verifySep29MemoRequired(
      { TRANSFER_SERVER: SEP6, CURRENCIES: [{ code: 'USDC', issuer: ISSUER }] },
      fetchImpl,
    );
    expect(r.withdrawAssets[0]?.candidates).toEqual([]);
  });

  it('warns when /info cannot be read, and skips servers that are not https', async () => {
    const fetchImpl = router({
      [`${SEP6}/info`]: () => new Response('', { status: 403 }),
      [`${SEP24}/info`]: () => {
        throw new Error('timeout');
      },
    });
    const r = await verifySep29MemoRequired(
      { TRANSFER_SERVER: SEP6, TRANSFER_SERVER_SEP0024: SEP24 },
      fetchImpl,
    );
    expect(r.diagnostics.map((d) => d.message)).toEqual([
      expect.stringContaining('HTTP 403'),
      expect.stringContaining('timeout'),
    ]);

    const plain = router({});
    await verifySep29MemoRequired({ TRANSFER_SERVER: 'http://anchor.example.com' }, plain);
    expect(plain.calls).toEqual([]);
  });

  it('can skip the /info cross-check', async () => {
    const fetchImpl = router({});
    const r = await new Sep29MemoRequiredVerifier(fetchImpl, {
      checkTransferServers: false,
    }).verify({ TRANSFER_SERVER: SEP6 });
    expect(r.withdrawAssets).toEqual([]);
    expect(fetchImpl.calls).toEqual([]);
  });
});

describe('verifySep29Domain', () => {
  it('reads stellar.toml from the domain, then verifies it', async () => {
    const fetchImpl = router({
      'https://anchor.example.com/.well-known/stellar.toml': `ACCOUNTS = ["${A}"]\n`,
      [`${HORIZON}/accounts/${A}`]: account({ [MEMO_REQUIRED_KEY]: 'MQ==' }),
    });
    const r = await verifySep29Domain('https://anchor.example.com/', fetchImpl);
    expect(r.accounts[0]?.status).toBe('compliant');
  });

  it('fails loudly when stellar.toml cannot be fetched', async () => {
    await expect(verifySep29Domain('anchor.example.com', router({}))).rejects.toThrow('HTTP 404');
  });
});

describe('renderSep29Report', () => {
  it('lists each account, withdrawable asset and diagnostic', async () => {
    const fetchImpl = router({
      'https://a.example/sep6/info': { withdraw: { USDC: { enabled: true } } },
      [`${HORIZON}/accounts/${A}`]: account({ [MEMO_REQUIRED_KEY]: b64('true') }),
    });
    const r = await verifySep29MemoRequired(
      { TRANSFER_SERVER: 'https://a.example/sep6', ACCOUNTS: [A, MUXED] },
      fetchImpl,
    );
    const text = renderSep29Report(r);
    expect(text).toContain(`${A}  wrong value "true"  (ACCOUNTS[0])`);
    expect(text).toContain(`${MUXED}  muxed account, exempt`);
    expect(text).toContain('TRANSFER_SERVER withdraws USDC');
    expect(text).toContain('[sep29/memo-required-malformed]');
    expect(text.trimEnd().endsWith('FAILED')).toBe(true);
  });

  it('says when nothing was declared, and copes with a diagnostic without a suggestion', () => {
    const text = renderSep29Report({
      accounts: [],
      withdrawAssets: [],
      ok: true,
      diagnostics: [{ rule: 'r', severity: 'warning', category: 'network', message: 'm' }],
    });
    expect(text).toContain('No accounts declared');
    expect(text.trimEnd().endsWith('OK')).toBe(true);
  });
});

import { describe, expect, it } from 'vitest';
import * as stellar from '@stellar/stellar-base';
import { StrKey, xdr } from '@stellar/stellar-base';
import {
  SEP40_RULES,
  Sep40OracleValidator,
  SorobanSep40Client,
  assetKey,
  computeSeparatedTwap,
  decodeSep40Asset,
  decodeSep40ContractSpec,
  decodeSep40PriceData,
  encodeSep40Asset,
  renderSep40Report,
  validateSep40Feed,
  type Sep40FeedSnapshot,
} from '../../src/protocols/sep40OracleValidator.js';

const CONTRACT = StrKey.encodeContract(Buffer.alloc(32, 5));
const OTHER_CONTRACT = StrKey.encodeContract(Buffer.alloc(32, 6));

const tU32 = () => xdr.ScSpecTypeDef.scSpecTypeU32();
const tU64 = () => xdr.ScSpecTypeDef.scSpecTypeU64();
const tI128 = () => xdr.ScSpecTypeDef.scSpecTypeI128();
const tAddr = () => xdr.ScSpecTypeDef.scSpecTypeAddress();
const tSymbol = () => xdr.ScSpecTypeDef.scSpecTypeSymbol();
const tOpt = (t: xdr.ScSpecTypeDef) =>
  xdr.ScSpecTypeDef.scSpecTypeOption(new xdr.ScSpecTypeOption({ valueType: t }));
const tVec = (t: xdr.ScSpecTypeDef) =>
  xdr.ScSpecTypeDef.scSpecTypeVec(new xdr.ScSpecTypeVec({ elementType: t }));
const tUdt = (name: string) => xdr.ScSpecTypeDef.scSpecTypeUdt(new xdr.ScSpecTypeUdt({ name }));

function fn(name: string, inputs: [string, xdr.ScSpecTypeDef][], outputs: xdr.ScSpecTypeDef[]) {
  return xdr.ScSpecEntry.scSpecEntryFunctionV0(
    new xdr.ScSpecFunctionV0({
      doc: '',
      name,
      inputs: inputs.map(
        ([inputName, type]) => new xdr.ScSpecFunctionInputV0({ doc: '', name: inputName, type }),
      ),
      outputs,
    }),
  );
}

function compliantEntries(): xdr.ScSpecEntry[] {
  return [
    xdr.ScSpecEntry.scSpecEntryUdtStructV0(
      new xdr.ScSpecUdtStructV0({
        doc: '',
        lib: '',
        name: 'PriceData',
        fields: [
          new xdr.ScSpecUdtStructFieldV0({ doc: '', name: 'price', type: tI128() }),
          new xdr.ScSpecUdtStructFieldV0({ doc: '', name: 'timestamp', type: tU64() }),
        ],
      }),
    ),
    xdr.ScSpecEntry.scSpecEntryUdtUnionV0(
      new xdr.ScSpecUdtUnionV0({
        doc: '',
        lib: '',
        name: 'Asset',
        cases: [
          xdr.ScSpecUdtUnionCaseV0.scSpecUdtUnionCaseTupleV0(
            new xdr.ScSpecUdtUnionCaseTupleV0({
              doc: '',
              name: 'Stellar',
              type: [tAddr()],
            }),
          ),
          xdr.ScSpecUdtUnionCaseV0.scSpecUdtUnionCaseTupleV0(
            new xdr.ScSpecUdtUnionCaseTupleV0({
              doc: '',
              name: 'Other',
              type: [tSymbol()],
            }),
          ),
        ],
      }),
    ),
    fn('base', [], [tUdt('Asset')]),
    fn('assets', [], [tVec(tUdt('Asset'))]),
    fn('decimals', [], [tU32()]),
    fn('resolution', [], [tU32()]),
    fn(
      'price',
      [
        ['asset', tUdt('Asset')],
        ['timestamp', tU64()],
      ],
      [tOpt(tUdt('PriceData'))],
    ),
    fn(
      'prices',
      [
        ['asset', tUdt('Asset')],
        ['records', tU32()],
      ],
      [tOpt(tVec(tUdt('PriceData')))],
    ),
    fn('lastprice', [['asset', tUdt('Asset')]], [tOpt(tUdt('PriceData'))]),
  ];
}

function encodeU32(value: number): Buffer {
  const bytes: number[] = [];
  let rest = value;
  do {
    let byte = rest & 0x7f;
    rest >>>= 7;
    if (rest !== 0) byte |= 0x80;
    bytes.push(byte);
  } while (rest !== 0);
  return Buffer.from(bytes);
}

function wasmWithEntries(entries: xdr.ScSpecEntry[]): Buffer {
  const payload = Buffer.concat(entries.map((entry) => entry.toXDR()));
  const name = Buffer.from('contractspecv0', 'utf8');
  const content = Buffer.concat([encodeU32(name.length), name, payload]);
  const header = Buffer.from([0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00]);
  return Buffer.concat([header, Buffer.from([0x00]), encodeU32(content.length), content]);
}

const FEED: Sep40FeedSnapshot = {
  base: { kind: 'other', symbol: 'USD' },
  assets: [{ kind: 'stellar', contractId: CONTRACT }],
  decimals: 7,
  resolution: 60,
  lastPrices: [
    { asset: { kind: 'stellar', contractId: CONTRACT }, price: 150_000_000n, timestamp: 9960 },
  ],
  prices: [
    {
      asset: { kind: 'stellar', contractId: CONTRACT },
      records: [
        { price: 100n, timestamp: 9960 },
        { price: 200n, timestamp: 9900 },
        { price: 300n, timestamp: 9840 },
      ],
    },
  ],
  now: 10_000,
};

describe('SEP-40 contract spec', () => {
  it('decodes a compliant spec and reports no diagnostics', () => {
    const spec = decodeSep40ContractSpec(wasmWithEntries(compliantEntries()));
    expect(spec).toBeDefined();
    expect(spec?.functions.map((f) => f.name)).toContain('lastprice');
    expect(spec?.structs[0]?.name).toBe('PriceData');
    expect(spec?.unions[0]?.cases.map((c) => c.name)).toEqual(['Stellar', 'Other']);
    expect(new Sep40OracleValidator().checkSpec(wasmWithEntries(compliantEntries()))).toEqual([]);
  });

  it('returns spec-unreadable when the WASM has no spec section', () => {
    const wasm = Buffer.from([0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00]);
    expect(new Sep40OracleValidator().checkSpec(wasm)[0]?.rule).toBe(SEP40_RULES.specUnreadable);
  });

  it('flags a missing function', () => {
    const entries = compliantEntries().filter(
      (entry) =>
        entry.switch().name !== 'scSpecEntryFunctionV0' ||
        entry.functionV0().name().toString() !== 'lastprice',
    );
    const diagnostics = new Sep40OracleValidator().checkSpec(wasmWithEntries(entries));
    expect(diagnostics.map((d) => d.rule)).toContain(SEP40_RULES.missingFunction);
    expect(diagnostics.find((d) => d.rule === SEP40_RULES.missingFunction)?.message).toContain(
      'lastprice',
    );
  });

  it('flags function type and parameter mismatches', () => {
    const entries = compliantEntries().map((entry) => {
      if (entry.switch().name !== 'scSpecEntryFunctionV0') return entry;
      const name = entry.functionV0().name().toString();
      if (name === 'decimals') return fn('decimals', [], [tU64()]);
      if (name === 'price') {
        return fn(
          'price',
          [
            ['timestamp', tU64()],
            ['asset', tUdt('Asset')],
          ],
          [tOpt(tUdt('PriceData'))],
        );
      }
      if (name === 'resolution') return fn('resolution', [['bogus', tU32()]], [tU32()]);
      if (name === 'lastprice')
        return fn('lastprice', [['asset', tUdt('Asset')]], [tUdt('PriceData')]);
      return entry;
    });
    const diagnostics = new Sep40OracleValidator().checkSpec(wasmWithEntries(entries));
    const messages = diagnostics
      .filter((d) => d.rule === SEP40_RULES.typeMismatch)
      .map((d) => d.message);
    expect(messages.some((m) => m.includes('decimals return type'))).toBe(true);
    expect(messages.some((m) => m.includes('price parameter 1'))).toBe(true);
    expect(messages.some((m) => m.includes('resolution takes 1 parameter'))).toBe(true);
    expect(messages.some((m) => m.includes('lastprice return type'))).toBe(true);
  });

  it('flags a missing or malformed PriceData struct', () => {
    const withoutStruct = compliantEntries().filter(
      (entry) => entry.switch().name !== 'scSpecEntryUdtStructV0',
    );
    expect(
      new Sep40OracleValidator().checkSpec(wasmWithEntries(withoutStruct)).map((d) => d.rule),
    ).toContain(SEP40_RULES.missingStruct);

    const wrongFields = compliantEntries().map((entry) => {
      if (entry.switch().name !== 'scSpecEntryUdtStructV0') return entry;
      return xdr.ScSpecEntry.scSpecEntryUdtStructV0(
        new xdr.ScSpecUdtStructV0({
          doc: '',
          lib: '',
          name: 'PriceData',
          fields: [
            new xdr.ScSpecUdtStructFieldV0({ doc: '', name: 'timestamp', type: tU64() }),
            new xdr.ScSpecUdtStructFieldV0({ doc: '', name: 'price', type: tI128() }),
          ],
        }),
      );
    });
    expect(
      new Sep40OracleValidator().checkSpec(wasmWithEntries(wrongFields)).map((d) => d.rule),
    ).toContain(SEP40_RULES.structMismatch);
  });

  it('flags missing, extra and mistyped Asset variants', () => {
    const makeUnion = (cases: [string, xdr.ScSpecTypeDef[]][]) => {
      const entries = compliantEntries().map((entry) => {
        if (entry.switch().name !== 'scSpecEntryUdtUnionV0') return entry;
        return xdr.ScSpecEntry.scSpecEntryUdtUnionV0(
          new xdr.ScSpecUdtUnionV0({
            doc: '',
            lib: '',
            name: 'Asset',
            cases: cases.map(([name, types]) =>
              xdr.ScSpecUdtUnionCaseV0.scSpecUdtUnionCaseTupleV0(
                new xdr.ScSpecUdtUnionCaseTupleV0({ doc: '', name, type: types }),
              ),
            ),
          }),
        );
      });
      return new Sep40OracleValidator().checkSpec(wasmWithEntries(entries));
    };
    expect(makeUnion([['Stellar', [tAddr()]]]).map((d) => d.rule)).toContain(
      SEP40_RULES.invalidAsset,
    );
    const extra = makeUnion([
      ['Stellar', [tAddr()]],
      ['Other', [tSymbol()]],
      ['Fiat', [tSymbol()]],
    ]);
    expect(extra.find((d) => d.message.includes('non-standard'))?.rule).toBe(
      SEP40_RULES.invalidAsset,
    );
    const wrongType = makeUnion([
      ['Stellar', [tSymbol()]],
      ['Other', [tSymbol()]],
    ]);
    expect(wrongType.map((d) => d.rule)).toContain(SEP40_RULES.structMismatch);
  });

  it('flags a missing Asset union', () => {
    const entries = compliantEntries().filter(
      (entry) => entry.switch().name !== 'scSpecEntryUdtUnionV0',
    );
    expect(
      new Sep40OracleValidator().checkSpec(wasmWithEntries(entries)).map((d) => d.rule),
    ).toContain(SEP40_RULES.missingStruct);
  });
});

describe('SEP-40 feed validation', () => {
  it('accepts a fresh compliant feed and computes the TWAP', () => {
    const report = validateSep40Feed(FEED);
    expect(report.diagnostics).toEqual([]);
    expect(report.ok).toBe(true);
    expect(report.twaps).toEqual([
      { asset: assetKey(FEED.assets[0]!), twap: '150', min: '100', max: '300', records: 3 },
    ]);
  });

  it('flags stale, future and misaligned prices', () => {
    const stale = validateSep40Feed({
      ...FEED,
      lastPrices: [{ ...FEED.lastPrices[0]!, timestamp: 9000 }],
      prices: undefined,
    });
    expect(stale.diagnostics.map((d) => d.rule)).toContain(SEP40_RULES.stalePrice);

    const future = validateSep40Feed({
      ...FEED,
      lastPrices: [{ ...FEED.lastPrices[0]!, timestamp: 10_020 }],
      prices: undefined,
    });
    expect(future.diagnostics.map((d) => d.rule)).toContain(SEP40_RULES.futureTimestamp);

    const misaligned = validateSep40Feed({
      ...FEED,
      lastPrices: [{ ...FEED.lastPrices[0]!, timestamp: 9961 }],
      prices: undefined,
    });
    expect(misaligned.diagnostics.map((d) => d.rule)).toContain(SEP40_RULES.misalignedTimestamp);
  });

  it('flags zero or negative prices', () => {
    for (const price of [0n, -5n]) {
      const report = validateSep40Feed({
        ...FEED,
        lastPrices: [{ ...FEED.lastPrices[0]!, price }],
        prices: undefined,
      });
      expect(report.diagnostics.map((d) => d.rule)).toContain(SEP40_RULES.nonPositivePrice);
      expect(report.ok).toBe(false);
    }
    const bad = validateSep40Feed({
      ...FEED,
      lastPrices: [{ ...FEED.lastPrices[0]!, price: 'abc' }],
      prices: undefined,
    });
    expect(bad.diagnostics.map((d) => d.rule)).toContain(SEP40_RULES.invalidNumber);
  });

  it('flags missing prices for declared assets', () => {
    const report = validateSep40Feed({ ...FEED, lastPrices: [], prices: undefined });
    expect(report.diagnostics.map((d) => d.rule)).toContain(SEP40_RULES.missingPrice);
  });

  it('flags bad assets, decimals, resolution and duplicate assets', () => {
    const report = validateSep40Feed({
      ...FEED,
      base: { kind: 'stellar', contractId: 'not-a-contract' },
      assets: [
        { kind: 'other', symbol: '' },
        { kind: 'stellar', contractId: OTHER_CONTRACT },
        { kind: 'stellar', contractId: OTHER_CONTRACT },
      ],
      decimals: 99,
      resolution: 0,
      lastPrices: [],
      prices: undefined,
    });
    const rules = report.diagnostics.map((d) => d.rule);
    expect(rules).toContain(SEP40_RULES.invalidAsset);
    expect(rules.filter((r) => r === SEP40_RULES.invalidNumber).length).toBeGreaterThanOrEqual(2);
  });

  it('flags non-monotonic history and gaps', () => {
    const unordered = validateSep40Feed({
      ...FEED,
      prices: [
        {
          asset: FEED.assets[0]!,
          records: [
            { price: 100n, timestamp: 9900 },
            { price: 200n, timestamp: 9960 },
          ],
        },
      ],
    });
    expect(unordered.diagnostics.map((d) => d.rule)).toContain(SEP40_RULES.historyOrder);
    expect(unordered.twaps).toEqual([]);

    const gap = validateSep40Feed({
      ...FEED,
      prices: [
        {
          asset: FEED.assets[0]!,
          records: [
            { price: 100n, timestamp: 9960 },
            { price: 200n, timestamp: 9840 },
          ],
        },
      ],
    });
    expect(gap.diagnostics.map((d) => d.rule)).toContain(SEP40_RULES.historyGap);
  });

  it('warns on an empty history and validates computeSeparatedTwap edges', () => {
    const empty = validateSep40Feed({
      ...FEED,
      prices: [{ asset: FEED.assets[0]!, records: [] }],
    });
    expect(empty.diagnostics.map((d) => d.rule)).toContain(SEP40_RULES.missingPrice);
    expect(computeSeparatedTwap([], 60)).toBeUndefined();
    expect(computeSeparatedTwap([{ price: 1, timestamp: 100 }], 60)).toBeUndefined();
    expect(
      computeSeparatedTwap(
        [
          { price: 'x', timestamp: 100 },
          { price: 1, timestamp: 40 },
        ],
        60,
      ),
    ).toBeUndefined();
  });
});

describe('SEP-40 ScVal encoding and RPC client', () => {
  it('round-trips Asset values', () => {
    const stellar = { kind: 'stellar', contractId: CONTRACT } as const;
    const other = { kind: 'other', symbol: 'EUR' } as const;
    expect(decodeSep40Asset(encodeSep40Asset(stellar))).toEqual(stellar);
    expect(decodeSep40Asset(encodeSep40Asset(other))).toEqual(other);
    expect(() => decodeSep40Asset(xdr.ScVal.scvU32(1))).toThrow(/Vec/);
    expect(() => decodeSep40Asset(xdr.ScVal.scvVec([xdr.ScVal.scvSymbol('Nope')]))).toThrow(
      /Unsupported/,
    );
    expect(() => decodeSep40Asset(xdr.ScVal.scvVec([xdr.ScVal.scvU32(1)]))).toThrow(/variant/);
  });

  it('round-trips PriceData values', () => {
    const price = (150_000_000n << 64n) + 1n;
    const scVal = xdr.ScVal.scvMap([
      new xdr.ScMapEntry({
        key: xdr.ScVal.scvSymbol('price'),
        val: xdr.ScVal.scvI128(
          new xdr.Int128Parts({
            hi: new xdr.Int64(BigInt.asIntN(64, price >> 64n)),
            lo: new xdr.Uint64(price & 0xffffffffffffffffn),
          }),
        ),
      }),
      new xdr.ScMapEntry({
        key: xdr.ScVal.scvSymbol('timestamp'),
        val: xdr.ScVal.scvU64(new xdr.Uint64(9960)),
      }),
    ]);
    expect(decodeSep40PriceData(scVal)).toEqual({ price, timestamp: 9960 });
    expect(() => decodeSep40PriceData(xdr.ScVal.scvVoid())).toThrow(/Map/);
    expect(() =>
      decodeSep40PriceData(
        xdr.ScVal.scvMap([
          new xdr.ScMapEntry({ key: xdr.ScVal.scvSymbol('price'), val: xdr.ScVal.scvU32(1) }),
        ]),
      ),
    ).toThrow(/price: i128/);
  });

  const encodePrice = (price: bigint, timestamp: number) =>
    xdr.ScVal.scvMap([
      new xdr.ScMapEntry({
        key: xdr.ScVal.scvSymbol('price'),
        val: xdr.ScVal.scvI128(
          new xdr.Int128Parts({
            hi: new xdr.Int64(BigInt.asIntN(64, price >> 64n)),
            lo: new xdr.Uint64(price & 0xffffffffffffffffn),
          }),
        ),
      }),
      new xdr.ScMapEntry({
        key: xdr.ScVal.scvSymbol('timestamp'),
        val: xdr.ScVal.scvU64(new xdr.Uint64(timestamp)),
      }),
    ]);

  function rpcResponses(): (method: string, fn?: string) => unknown {
    const asset = encodeSep40Asset({ kind: 'stellar', contractId: CONTRACT });
    return (_method, fn) => {
      switch (fn) {
        case 'base':
          return encodeSep40Asset({ kind: 'other', symbol: 'USD' });
        case 'assets':
          return xdr.ScVal.scvVec([asset]);
        case 'decimals':
          return xdr.ScVal.scvU32(7);
        case 'resolution':
          return xdr.ScVal.scvU32(60);
        case 'lastprice':
          return encodePrice(150_000_000n, 9960);
        case 'prices':
          return xdr.ScVal.scvVec([
            encodePrice(100n, 9960),
            encodePrice(200n, 9900),
            encodePrice(300n, 9840),
          ]);
        default:
          return xdr.ScVal.scvVoid();
      }
    };
  }

  function mockFetch(options: { fail?: boolean; rpcError?: boolean; noResult?: boolean } = {}) {
    const respond = rpcResponses();
    const calls: string[] = [];
    const fetchImpl = (async (_url: string | URL | Request, init?: RequestInit) => {
      const request = JSON.parse(String(init?.body)) as {
        method: string;
        params?: { transaction?: string };
      };
      calls.push(request.method);
      if (options.fail) return new Response('nope', { status: 500 });
      if (options.rpcError) {
        return new Response(JSON.stringify({ error: { message: 'boom' } }), { status: 200 });
      }
      if (options.noResult) {
        return new Response(JSON.stringify({ result: {} }), { status: 200 });
      }
      // Decode the simulated transaction to find the invoked function name.
      const { TransactionBuilder, Networks } = stellar;
      const tx = TransactionBuilder.fromXDR(request.params?.transaction ?? '', Networks.TESTNET);
      const inner = 'innerTransaction' in tx ? tx.innerTransaction : tx;
      const op = inner.operations[0];
      if (op?.type !== 'invokeHostFunction') throw new Error('expected invokeHostFunction');
      const fnName = op.func.invokeContract().functionName().toString();
      const value = respond(request.method, fnName);
      return new Response(
        JSON.stringify({ result: { results: [{ xdr: (value as xdr.ScVal).toXDR('base64') }] } }),
        { status: 200 },
      );
    }) as unknown as typeof fetch;
    return { fetchImpl, calls };
  }

  it('reads the feed through mocked Soroban RPC simulations', async () => {
    const { fetchImpl, calls } = mockFetch();
    const client = new SorobanSep40Client(CONTRACT, 'https://rpc.example', fetchImpl);
    expect(await client.readBase()).toEqual({ kind: 'other', symbol: 'USD' });
    expect(await client.readAssets()).toEqual([{ kind: 'stellar', contractId: CONTRACT }]);
    expect(await client.readDecimals()).toBe(7);
    expect(await client.readResolution()).toBe(60);
    expect(await client.readLastPrice({ kind: 'other', symbol: 'BTC' })).toEqual({
      price: 150_000_000n,
      timestamp: 9960,
    });
    expect(await client.readPrices({ kind: 'other', symbol: 'BTC' }, 3)).toHaveLength(3);
    expect(calls).toEqual(Array(6).fill('simulateTransaction'));

    const validator = new Sep40OracleValidator(fetchImpl);
    const feed = await validator.readFeed(CONTRACT, 'https://rpc.example', {
      now: 10_000,
      historyRecords: 3,
    });
    expect(feed.decimals).toBe(7);
    expect(feed.lastPrices).toHaveLength(1);
    expect(feed.prices?.[0]?.records).toHaveLength(3);
  });

  it('handles a null Option from lastprice and prices', async () => {
    const fetchImpl = (async (_u: string | URL | Request, init?: RequestInit) => {
      const request = JSON.parse(String(init?.body)) as { params?: { transaction?: string } };
      const { TransactionBuilder, Networks } = stellar;
      const tx = TransactionBuilder.fromXDR(request.params?.transaction ?? '', Networks.TESTNET);
      const inner = 'innerTransaction' in tx ? tx.innerTransaction : tx;
      const op = inner.operations[0];
      if (op?.type !== 'invokeHostFunction') throw new Error('expected invokeHostFunction');
      const fnName = op.func.invokeContract().functionName().toString();
      const value =
        fnName === 'decimals' || fnName === 'resolution'
          ? xdr.ScVal.scvU32(60)
          : fnName === 'assets'
            ? xdr.ScVal.scvVec([encodeSep40Asset({ kind: 'other', symbol: 'X' })])
            : fnName === 'base'
              ? encodeSep40Asset({ kind: 'other', symbol: 'USD' })
              : xdr.ScVal.scvVoid();
      return new Response(
        JSON.stringify({ result: { results: [{ xdr: value.toXDR('base64') }] } }),
        { status: 200 },
      );
    }) as unknown as typeof fetch;
    const client = new SorobanSep40Client(CONTRACT, 'https://rpc.example', fetchImpl);
    expect(await client.readLastPrice({ kind: 'other', symbol: 'X' })).toBeUndefined();
    expect(await client.readPrices({ kind: 'other', symbol: 'X' }, 2)).toBeUndefined();
  });

  it('reports RPC errors readably', async () => {
    const client = new SorobanSep40Client(
      CONTRACT,
      'https://rpc.example',
      mockFetch({ fail: true }).fetchImpl,
    );
    await expect(client.readBase()).rejects.toThrow(/HTTP 500/);
    const rpcError = new SorobanSep40Client(
      CONTRACT,
      'https://rpc.example',
      mockFetch({ rpcError: true }).fetchImpl,
    );
    await expect(rpcError.readBase()).rejects.toThrow(/Soroban RPC error: boom/);
    const noResult = new SorobanSep40Client(
      CONTRACT,
      'https://rpc.example',
      mockFetch({ noResult: true }).fetchImpl,
    );
    await expect(noResult.readBase()).rejects.toThrow(/no result/);
  });

  it('verifyOnChain combines spec and feed checks', async () => {
    const { fetchImpl } = mockFetch();
    const validator = new Sep40OracleValidator(fetchImpl);
    const report = await validator.verifyOnChain(CONTRACT, 'https://rpc.example', {
      now: 10_000,
      historyRecords: 3,
      fetchedWasm: wasmWithEntries(compliantEntries()),
    });
    expect(report.ok).toBe(true);
    expect(report.diagnostics).toEqual([]);
    expect(report.twaps).toHaveLength(1);
    expect(report.spec?.functions.length).toBe(7);
  });

  it('verifyOnChain reports spec-less WASM and RPC simulation failures', async () => {
    const wasm = Buffer.from([0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00]);
    const validator = new Sep40OracleValidator(mockFetch({ fail: true }).fetchImpl);
    const report = await validator.verifyOnChain(CONTRACT, 'https://rpc.example', {
      fetchedWasm: wasm,
    });
    const rules = report.diagnostics.map((d) => d.rule);
    expect(rules).toContain(SEP40_RULES.specUnreadable);
    expect(rules).toContain(SEP40_RULES.rpcError);
    expect(report.ok).toBe(false);
  });

  it('renders a text report', () => {
    const report = new Sep40OracleValidator().validateFeed(FEED);
    const text = renderSep40Report(report);
    expect(text).toContain('SEP-40 oracle conformance:');
    expect(text).toContain('verdict: compliant');
    expect(text).toContain('TWAP');
    expect(text).toContain('sep-0040.md');
  });
});

describe('verify-sep40 CLI', () => {
  it('validates an offline fixture and exits 0', async () => {
    const { execFile } = await import('node:child_process');
    const { promisify } = await import('node:util');
    const { mkdtemp, rm, writeFile } = await import('node:fs/promises');
    const { tmpdir } = await import('node:os');
    const { join, dirname } = await import('node:path');
    const { fileURLToPath } = await import('node:url');
    const run = promisify(execFile);
    const here = dirname(fileURLToPath(import.meta.url));
    const cliPath = join(here, '..', '..', 'dist', 'cli.js');
    const dir = await mkdtemp(join(tmpdir(), 'sep40-cli-'));
    try {
      const fixture = {
        wasmBase64: wasmWithEntries(compliantEntries()).toString('base64'),
        feed: {
          ...FEED,
          lastPrices: [{ ...FEED.lastPrices[0]!, price: '150000000', timestamp: 9960 }],
          prices: [
            {
              asset: FEED.assets[0]!,
              records: [
                { price: '100', timestamp: 9960 },
                { price: '200', timestamp: 9900 },
                { price: '300', timestamp: 9840 },
              ],
            },
          ],
        },
      };
      await writeFile(join(dir, 'fixture.json'), JSON.stringify(fixture));
      const runCli = async (args: string[]) => {
        try {
          const { stdout, stderr } = await run('node', [cliPath, ...args], {
            cwd: dir,
            env: { ...process.env, NO_COLOR: '1' },
          });
          return { code: 0, stdout, stderr };
        } catch (error) {
          const e = error as { code?: number; stdout?: string; stderr?: string };
          return { code: e.code ?? 1, stdout: e.stdout ?? '', stderr: e.stderr ?? '' };
        }
      };
      const ok = await runCli([
        'verify-sep40',
        '--contract-id',
        CONTRACT,
        '--fixture',
        'fixture.json',
        '--now',
        '10000',
      ]);
      expect(ok.code).toBe(0);
      expect(ok.stdout).toContain('verdict: compliant');

      const json = await runCli([
        'verify-sep40',
        '--contract-id',
        CONTRACT,
        '--fixture',
        'fixture.json',
        '--now',
        '10000',
        '--json',
      ]);
      expect(json.code).toBe(0);
      expect(JSON.parse(json.stdout).ok).toBe(true);

      expect((await runCli(['verify-sep40'])).code).toBe(2);
      expect(
        (await runCli(['verify-sep40', '--contract-id', CONTRACT, '--fixture', 'missing.json']))
          .code,
      ).toBe(2);
      const help = await runCli(['--help']);
      expect(help.stdout).toContain('verify-sep40');
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });
});

import {
  Account,
  Asset,
  Keypair,
  MuxedAccount,
  Networks,
  Operation,
  TransactionBuilder,
  xdr,
} from '@stellar/stellar-base';
import { describe, expect, it } from 'vitest';
import {
  SdexOfferValidator,
  approximatePrice,
  parseDecimal,
  parseEnvelopeOffers,
  spreadBps,
  type SdexOffer,
  type SdexReport,
  type SdexValidationOptions,
} from '../../src/classic/sdexOfferValidator.js';

const source = Keypair.random();
const seller = source.publicKey();
const other = Keypair.random().publicKey();
const XLM = Asset.native();
const USD = new Asset('USD', other);
const EUR = new Asset('EUR', other);
const codes = (r: SdexReport): string[] => r.findings.map((f) => f.code);
const units = (n: number): bigint => BigInt(n) * 10_000_000n;

let nextId = 1;
function offer(extra: Partial<SdexOffer> = {}): SdexOffer {
  return {
    kind: 'horizon',
    offerId: String(nextId++),
    seller,
    selling: EUR,
    buying: USD,
    amount: units(100),
    price: { n: 11n, d: 10n },
    ...extra,
  };
}
/** Sells USD for EUR at a price expressed as USD per EUR. */
const bid = (n: bigint, d: bigint, extra: Partial<SdexOffer> = {}): SdexOffer =>
  offer({ selling: USD, buying: EUR, price: { n: d, d: n }, ...extra });
const ask = (n: bigint, d: bigint, extra: Partial<SdexOffer> = {}): SdexOffer =>
  offer({ price: { n, d }, ...extra });
const validate = (offers: SdexOffer[], options?: SdexValidationOptions): SdexReport =>
  new SdexOfferValidator(options).validate(offers);

function build(ops: xdr.Operation[], from: Account | MuxedAccount = new Account(seller, '1')) {
  const builder = new TransactionBuilder(from, {
    fee: '100',
    networkPassphrase: Networks.TESTNET,
  });
  ops.forEach((op) => builder.addOperation(op));
  return builder.setTimeout(0).build();
}

describe('rational arithmetic', () => {
  it('approximates decimals with int32 fractions', () => {
    expect(approximatePrice('1.25')).toEqual({
      price: { n: 5n, d: 4n },
      exact: true,
      errorPpb: 0n,
    });
    expect(approximatePrice('2147483647').exact).toBe(true);
    const pi = approximatePrice('3.14159265358979');
    expect(pi.exact).toBe(false);
    expect(pi.errorPpb).toBe(1n);
    expect(approximatePrice('0.3333333333333').price).toEqual({ n: 1n, d: 3n });
    for (const value of ['2147483648', '0.0000000001', '0']) {
      expect(() => approximatePrice(value)).toThrow(RangeError);
    }
    expect(() => parseDecimal('1e5')).toThrow('Invalid decimal');
  });

  it('gives the same spread whichever asset is the base', () => {
    const a = spreadBps({ n: 99n, d: 100n }, { n: 101n, d: 100n });
    const b = spreadBps({ n: 100n, d: 101n }, { n: 100n, d: 99n });
    expect(a.n / a.d).toBe(200n);
    expect(a.n * b.d).toBe(b.n * a.d);
  });
});

describe('parseEnvelopeOffers', () => {
  const ops = [
    Operation.manageSellOffer({ selling: EUR, buying: USD, amount: '10', price: { n: 3, d: 2 } }),
    Operation.manageBuyOffer({
      selling: USD,
      buying: EUR,
      buyAmount: '5',
      price: '1.5',
      offerId: '7',
      source: other,
    }),
    Operation.createPassiveSellOffer({ selling: EUR, buying: XLM, amount: '1', price: '2' }),
    Operation.bumpSequence({ bumpTo: '9' }),
  ];

  it('reads all three offer operations from v1 and fee-bump envelopes', () => {
    const tx = build(ops);
    const parsed = parseEnvelopeOffers(tx.toXDR());
    expect(parsed.map((o) => [o.kind, o.offerId, o.seller, o.amount])).toEqual([
      ['manageSell', '0', seller, units(10)],
      ['manageBuy', '7', other, units(5)],
      ['createPassiveSell', '0', seller, units(1)],
    ]);
    tx.sign(source);
    const bump = TransactionBuilder.buildFeeBumpTransaction(source, '200', tx, Networks.TESTNET);
    expect(parseEnvelopeOffers(bump.toXDR())).toHaveLength(3);
  });

  it('reads v0 envelopes and resolves muxed sources', () => {
    const muxed = new MuxedAccount(new Account(seller, '1'), '42');
    const tx = build(ops.slice(0, 1), muxed);
    expect(parseEnvelopeOffers(tx.toXDR())[0]?.seller).toBe(seller);
    const v1 = tx.toEnvelope().v1().tx();
    const v0 = xdr.TransactionEnvelope.envelopeTypeTxV0(
      new xdr.TransactionV0Envelope({
        tx: new xdr.TransactionV0({
          sourceAccountEd25519: source.rawPublicKey(),
          fee: v1.fee(),
          seqNum: v1.seqNum(),
          timeBounds: null,
          memo: v1.memo(),
          operations: v1.operations(),
          ext: new xdr.TransactionV0Ext(0),
        }),
        signatures: [],
      }),
    );
    expect(parseEnvelopeOffers(v0.toXDR('base64'))[0]?.seller).toBe(seller);
    expect(() => parseEnvelopeOffers('nope')).toThrow('Invalid transaction envelope');
  });
});

describe('offer checks', () => {
  it('rejects bad prices, amounts and pairs', () => {
    expect(codes(validate([ask(2147483648n, 1n)]))).toEqual(['INVALID_PRICE']);
    expect(codes(validate([ask(1n, 2147483648n)]))).toEqual(['INVALID_PRICE']);
    expect(codes(validate([ask(0n, 1n)]))).toEqual(['INVALID_PRICE']);
    expect(codes(validate([ask(1n, -1n)]))).toEqual(['INVALID_PRICE']);
    expect(codes(validate([ask(1n, 1n, { offerId: '0', amount: 0n })]))).toEqual([
      'INVALID_AMOUNT',
    ]);
    expect(codes(validate([ask(1n, 1n, { buying: EUR })]))).toEqual(['SAME_ASSET']);
  });

  it('checks reduction and decimal agreement', () => {
    expect(codes(validate([ask(22n, 20n)]))).toEqual(['UNREDUCED_PRICE', 'ONE_SIDED_BOOK']);
    const at = (n: bigint, d: bigint, decimalPrice: string): string[] =>
      validate([ask(n, d, { decimalPrice, amount: units(1_000_000) })])
        .findings.filter((f) => f.code === 'PRICE_PRECISION_LOSS')
        .map((f) => f.severity);
    expect(at(1n, 3n, '0.3333333')).toEqual([]);
    expect(at(2n, 3n, '0.6666667')).toEqual([]);
    expect(at(1n, 3n, '0.3333')).toEqual(['medium']);
    expect(at(1n, 30_000_000n, '0.0000000')).toEqual(['low']);
    expect(at(3n, 20_000_000n, '0.0000002')).toEqual(['low']);
  });

  it('flags dust on either side of the trade', () => {
    const dust = (o: SdexOffer, options?: SdexValidationOptions): boolean =>
      codes(validate([o], options)).includes('DUST_OFFER');
    expect(dust(ask(1n, 1n, { selling: XLM, amount: 4_999_999n }))).toBe(true);
    expect(dust(ask(1n, 1n, { selling: XLM, amount: 5_000_000n }))).toBe(false);
    expect(dust(ask(1n, 100n, { buying: XLM, amount: units(10) }))).toBe(true);
    expect(dust(ask(1n, 100n, { amount: 99n }))).toBe(true);
    expect(dust(ask(1n, 1n), { minAmount: units(101) })).toBe(true);
    expect(dust(ask(1n, 1n), { minAmount: units(100) })).toBe(false);
    // Buys 10 EUR at 0.01 XLM each: the 0.1 XLM sold is what counts.
    expect(
      dust(
        offer({
          kind: 'manageBuy',
          selling: XLM,
          buying: EUR,
          amount: units(10),
          price: { n: 1n, d: 100n },
        }),
      ),
    ).toBe(true);
  });

  it('flags stale offers', () => {
    const o = ask(1n, 1n, { lastModified: '2026-01-01T00:00:00Z' });
    const now = new Date('2026-01-02T00:00:00Z');
    expect(codes(validate([o], { maxAgeSeconds: 3600, now }))).toContain('STALE_OFFER');
    expect(codes(validate([o], { maxAgeSeconds: 86_400, now }))).not.toContain('STALE_OFFER');
    expect(codes(validate([o], { maxAgeSeconds: 1 }))).toContain('STALE_OFFER');
  });
});

describe('books', () => {
  it('computes the spread and enforces the limit exactly', () => {
    const offers = [
      bid(98n, 100n),
      bid(99n, 100n),
      bid(97n, 100n),
      ask(102n, 100n),
      ask(101n, 100n),
      ask(103n, 100n),
    ];
    const report = validate(offers, { maxSpreadBps: 200 });
    expect(report.books).toMatchObject([
      { base: `EUR:${other}`, bestBid: '99/100', bestAsk: '101/100', spreadBps: 200 },
    ]);
    expect(report.ok).toBe(true);
    expect(codes(validate(offers, { maxSpreadBps: 199 }))).toContain('SPREAD_EXCEEDED');
    expect(validate([bid(1n, 1n)]).books[0]).not.toHaveProperty('spreadBps');
  });

  it('detects crossing in both directions, at equal prices too', () => {
    expect(codes(validate([bid(1n, 1n), ask(1n, 1n)]))).toEqual(['SELF_CROSSING']);
    const crossed = validate([ask(1n, 1n, { seller: other }), bid(11n, 10n)]);
    expect(codes(crossed)).toEqual(['CROSSED_BOOK']);
    expect(crossed.books[0]?.spreadBps).toBeLessThan(0);
  });

  it('distinguishes int32 prices that floats would merge', () => {
    const lower = bid(2147483645n, 2147483646n);
    const higher = ask(2147483646n, 2147483647n);
    expect(codes(validate([lower, higher]))).toEqual([]);
  });

  it('inverts manageBuy prices', () => {
    const buy = offer({ kind: 'manageBuy', selling: USD, buying: EUR, price: { n: 6n, d: 5n } });
    expect(codes(validate([ask(11n, 10n), buy]))).toEqual(['SELF_CROSSING']);
    expect(codes(validate([ask(13n, 10n), { ...buy, offerId: '0' }]))).toEqual([]);
  });

  it('lets passive offers rest at an equal price but not cross', () => {
    const passive = { kind: 'createPassiveSell', offerId: '0' } as const;
    expect(codes(validate([bid(1n, 1n), ask(1n, 1n, passive)]))).toEqual([]);
    expect(codes(validate([bid(2n, 1n), ask(1n, 1n, passive)]))).toEqual(['SELF_CROSSING']);
    // Updating a passive offer keeps it passive.
    const resting = ask(3n, 1n, { kind: 'createPassiveSell', offerId: '900' });
    const update = ask(1n, 1n, { kind: 'manageSell', offerId: '900' });
    expect(codes(validate([resting, bid(1n, 1n), update]))).toEqual([]);
  });

  it('applies cancellations and replacements in order', () => {
    const live = bid(1n, 1n, { offerId: '500' });
    const cancel = bid(1n, 1n, { offerId: '500', amount: 0n });
    const clean = validate([live, cancel, ask(1n, 1n)]);
    expect(clean.cancellations).toBe(1);
    expect(codes(clean)).toEqual(['ONE_SIDED_BOOK']);
    expect(codes(validate([live, ask(1n, 1n), cancel]))).toContain('SELF_CROSSING');
    expect(validate([live, cancel]).books).toEqual([]);
  });
});

describe('auditAccount', () => {
  const record = {
    id: '77',
    paging_token: '77',
    seller,
    selling: { asset_type: 'credit_alphanum4', asset_code: 'EUR', asset_issuer: other },
    buying: { asset_type: 'native' },
    amount: '100.0000000',
    price_r: { n: 2, d: 1 },
    price: '2.0000000',
    last_modified_time: '2026-01-01T00:00:00Z',
  };
  const respond = (records: object[]): typeof fetch =>
    (async () => new Response(JSON.stringify({ _embedded: { records } }))) as typeof fetch;

  it('checks a planned envelope against live offers', async () => {
    const envelopeXdr = build([
      Operation.manageSellOffer({ selling: XLM, buying: EUR, amount: '10', price: '0.5' }),
    ]).toXDR();
    const report = await new SdexOfferValidator().auditAccount(seller, {
      fetchImpl: respond([record]),
      envelopeXdr,
    });
    expect(report.offersChecked).toBe(2);
    expect(codes(report)).toEqual(['SELF_CROSSING']);
  });

  it('reports truncation, null metadata and invalid accounts', async () => {
    const many = Array.from({ length: 200 }, (_, i) => ({
      ...record,
      id: String(i + 1),
      price: undefined,
      last_modified_time: null,
    }));
    const report = await new SdexOfferValidator().auditAccount(seller, {
      fetchImpl: respond(many),
      maxPages: 1,
    });
    expect(codes(report)).toEqual(['ONE_SIDED_BOOK', 'RESULTS_TRUNCATED']);
    await expect(new SdexOfferValidator().auditAccount('G')).rejects.toThrow('Invalid account');
    await expect(
      new SdexOfferValidator().auditAccount(seller, {
        fetchImpl: respond([{ ...record, amount: 'x' }]),
      }),
    ).rejects.toThrow('Invalid amount');
  });
});

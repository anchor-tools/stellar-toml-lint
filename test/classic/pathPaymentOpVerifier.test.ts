import { describe, expect, it } from 'vitest';
import {
  Account,
  Asset,
  Keypair,
  Networks,
  Operation,
  TransactionBuilder,
  xdr,
} from '@stellar/stellar-base';
import {
  PathPaymentOpVerifier,
  type PathPaymentQuoteSnapshot,
} from '../../src/classic/pathPaymentOpVerifier.js';

const PASS = Networks.TESTNET;
const verifier = new PathPaymentOpVerifier();

function envelope(
  operation:
    | ReturnType<typeof Operation.pathPaymentStrictSend>
    | ReturnType<typeof Operation.pathPaymentStrictReceive>,
): string {
  const source = Keypair.random();
  return new TransactionBuilder(new Account(source.publicKey(), '1'), {
    fee: '100',
    networkPassphrase: PASS,
  })
    .addOperation(operation)
    .setTimeout(30)
    .build()
    .toXDR();
}

function send(
  options: {
    path?: Asset[];
    sendAsset?: Asset;
    destAsset?: Asset;
    sendAmount?: string;
    destMin?: string;
  } = {},
) {
  return Operation.pathPaymentStrictSend({
    sendAsset: options.sendAsset ?? Asset.native(),
    sendAmount: options.sendAmount ?? '1',
    destination: Keypair.random().publicKey(),
    destAsset: options.destAsset ?? Asset.native(),
    destMin: options.destMin ?? '0.5',
    path: options.path ?? [],
  });
}

function receive(
  options: {
    path?: Asset[];
    sendAsset?: Asset;
    destAsset?: Asset;
    sendMax?: string;
    destAmount?: string;
  } = {},
) {
  return Operation.pathPaymentStrictReceive({
    sendAsset: options.sendAsset ?? Asset.native(),
    sendMax: options.sendMax ?? '2',
    destination: Keypair.random().publicKey(),
    destAsset: options.destAsset ?? Asset.native(),
    destAmount: options.destAmount ?? '1',
    path: options.path ?? [],
  });
}

function issued(code: string, seed: number): Asset {
  return new Asset(code, Keypair.fromRawEd25519Seed(Buffer.alloc(32, seed)).publicKey());
}

function quote(
  sourceAsset: string,
  destinationAsset: string,
  rateNumerator = '1',
  rateDenominator = '1',
  availability: Pick<
    PathPaymentQuoteSnapshot,
    'availableInputStroops' | 'availableOutputStroops'
  > = {},
): PathPaymentQuoteSnapshot {
  return { sourceAsset, destinationAsset, rateNumerator, rateDenominator, ...availability };
}

describe('PathPaymentOpVerifier', () => {
  it('decodes strict-send native-to-credit assets and accepts five intermediate hops', () => {
    const intermediates = [
      issued('A', 1),
      issued('B', 2),
      issued('C', 3),
      issued('D', 4),
      issued('E', 5),
    ];
    const xdr = envelope(
      send({
        path: intermediates,
        destAsset: issued('USD', 6),
        destMin: '0.1',
      }),
    );
    const assets = [
      'native',
      ...intermediates.map((item) => item.toString()),
      issued('USD', 6).toString(),
    ];
    const trustedAssets = assets.slice(1).map((asset) => asset);
    const report = verifier.audit(xdr, { trustedAssets });

    expect(report.operations).toHaveLength(1);
    expect(report.operations[0]?.kind).toBe('pathPaymentStrictSend');
    expect(report.operations[0]?.intermediateAssets).toHaveLength(5);
    expect(report.ok).toBe(true);
    expect(report.issuerValidation).toBe('verified');
  });

  it('decodes V0 and fee-bump envelopes and credit assets with long codes', () => {
    const source = Keypair.random();
    const destination = Keypair.random();
    const credit = issued('LONGCODE', 16);
    const pathOperation = Operation.pathPaymentStrictSend({
      sendAsset: Asset.native(),
      sendAmount: '1',
      destination: destination.publicKey(),
      destAsset: credit,
      destMin: '0.5',
      path: [],
    });
    const v0Transaction = new xdr.TransactionV0({
      sourceAccountEd25519: source.rawPublicKey(),
      fee: 100,
      seqNum: xdr.Int64.fromString('1'),
      timeBounds: null,
      memo: xdr.Memo.memoNone(),
      operations: [pathOperation],
      ext: new xdr.TransactionV0Ext(0),
    });
    const v0Envelope = xdr.TransactionEnvelope.envelopeTypeTxV0(
      new xdr.TransactionV0Envelope({ tx: v0Transaction, signatures: [] }),
    ).toXDR('base64');
    const v0Report = verifier.audit(v0Envelope, { trustedAssets: [credit.toString()] });
    expect(v0Report.operations[0]?.destinationAsset).toBe(credit.toString());
    expect(v0Report.ok).toBe(true);

    const inner = new TransactionBuilder(new Account(source.publicKey(), '1'), {
      fee: '100',
      networkPassphrase: PASS,
    })
      .addOperation(pathOperation)
      .setTimeout(30)
      .build();
    const feeBump = TransactionBuilder.buildFeeBumpTransaction(
      Keypair.random(),
      '200',
      inner,
      PASS,
    );
    const feeBumpReport = verifier.audit(feeBump.toXDR(), {
      trustedAssets: [{ code: 'LONGCODE', issuer: credit.getIssuer() }],
    });
    expect(feeBumpReport.operations[0]?.kind).toBe('pathPaymentStrictSend');
    expect(feeBumpReport.ok).toBe(true);
  });

  it('detects repeated assets and repeated hops', () => {
    const middle = issued('USD', 7);
    const xdr = envelope(
      send({
        sendAsset: Asset.native(),
        path: [middle, Asset.native()],
        destAsset: middle,
      }),
    );
    const report = verifier.audit(xdr, { trustedAssets: [middle.toString()] });

    expect(report.findings.map((item) => item.code)).toContain('path-payment/circular-hop');
    expect(report.findings.map((item) => item.code)).toContain('path-payment/duplicate-hop');
    expect(report.ok).toBe(false);
  });

  it('warns when strict-send has zero destMin and issuer validation is unavailable', () => {
    const credit = issued('EUR', 8);
    const tx = xdr.TransactionEnvelope.fromXDR(
      envelope(send({ sendAsset: credit, destAsset: Asset.native(), destMin: '0.0000001' })),
      'base64',
    );
    const operation = (tx.value() as xdr.TransactionV1Envelope)
      .tx()
      .operations()[0] as xdr.Operation;
    (operation.body().value() as xdr.PathPaymentStrictSendOp).destMin(xdr.Int64.fromString('0'));
    const report = verifier.audit(tx.toXDR('base64'));

    expect(report.findings.map((item) => item.code)).toEqual(
      expect.arrayContaining([
        'path-payment/zero-dest-min',
        'path-payment/issuer-registry-missing',
      ]),
    );
    expect(report.ok).toBe(true);
    expect(report.issuerValidation).toBe('unavailable');
  });

  it('rejects issuers absent from stellar.toml and trusted assets', () => {
    const asset = issued('EUR', 9);
    const report = verifier.audit(envelope(send({ sendAsset: asset, destAsset: Asset.native() })), {
      toml: { CURRENCIES: [{ code: 'USD', issuer: Keypair.random().publicKey() }] },
    });

    expect(report.ok).toBe(false);
    expect(report.findings).toContainEqual(
      expect.objectContaining({ code: 'path-payment/unknown-issuer' }),
    );
  });

  it('detects strict-receive unbounded sendMax and simulates reverse ceiling rounding', () => {
    const middle = issued('BTC', 10);
    const destination = issued('USD', 12);
    const xdr = envelope(
      receive({
        sendAsset: Asset.native(),
        path: [middle],
        destAsset: destination,
        sendMax: '922337203685.4775807',
        destAmount: '0.0000002',
      }),
    );
    const route = ['native', middle.toString(), destination.toString()];
    const report = verifier.audit(xdr, {
      trustedAssets: [middle.toString()],
      snapshots: {
        quotes: [
          quote(route[0] as string, route[1] as string, '2', '3'),
          quote(route[1] as string, route[2] as string, '3', '2'),
        ],
      },
    });

    expect(report.findings.map((item) => item.code)).toContain('path-payment/unbounded-send-max');
    expect(report.operations[0]?.simulation).toMatchObject({
      direction: 'reverse-ceiling',
      feasible: true,
      requiredSendStroops: '3',
    });
  });

  it('simulates strict-send flooring, detects infeasible destMin and insufficient liquidity', () => {
    const middle = issued('USD', 11);
    const destination = issued('EUR', 13);
    const xdr = envelope(
      send({
        sendAsset: Asset.native(),
        path: [middle],
        destAsset: destination,
        sendAmount: '0.0000001',
        destMin: '0.0000001',
      }),
    );
    const route = ['native', middle.toString(), destination.toString()];
    const report = verifier.audit(xdr, {
      trustedAssets: [middle.toString()],
      snapshots: {
        quotes: [
          quote(route[0] as string, route[1] as string, '1', '2', {
            availableInputStroops: '0',
          }),
          quote(route[1] as string, route[2] as string, '1', '1'),
        ],
      },
    });

    expect(report.operations[0]?.simulation?.direction).toBe('forward-floor');
    expect(report.operations[0]?.simulation?.simulatedDestinationStroops).toBe('0');
    expect(report.findings.map((item) => item.code)).toEqual(
      expect.arrayContaining([
        'path-payment/liquidity-insufficient',
        'path-payment/rounds-to-zero',
        'path-payment/dest-min-unreachable',
      ]),
    );
    expect(report.ok).toBe(false);
  });

  it('requires a quote for every hop and handles a one-hop strict receive', () => {
    const destination = issued('USD', 14);
    const tx = envelope(receive({ sendAsset: Asset.native(), destAsset: destination }));
    const missing = verifier.audit(tx, { snapshots: { quotes: [] } });
    expect(missing.findings[0]?.code).toBe('path-payment/snapshot-missing');

    const feasible = verifier.audit(tx, {
      trustedAssets: [destination.toString()],
      snapshots: { quotes: [quote('native', destination.toString(), '1', '1')] },
    });
    expect(feasible.operations[0]?.simulation?.feasible).toBe(true);
  });

  it('detects reverse-ceiling liquidity and sendMax violations', () => {
    const destination = issued('USD', 17);
    const tx = envelope(
      receive({
        sendAsset: Asset.native(),
        destAsset: destination,
        sendMax: '0.0000001',
        destAmount: '1',
      }),
    );
    const report = verifier.audit(tx, {
      trustedAssets: [destination.toString()],
      snapshots: {
        quotes: [
          quote('native', destination.toString(), '1', '1', {
            availableOutputStroops: '0',
          }),
        ],
      },
    });

    expect(report.findings.map((item) => item.code)).toEqual(
      expect.arrayContaining([
        'path-payment/liquidity-insufficient',
        'path-payment/send-max-exceeded',
      ]),
    );
    expect(report.operations[0]?.simulation?.feasible).toBe(false);
  });

  it('rejects invalid quote ratios and non-positive execution amounts', () => {
    const destination = issued('EUR', 15);
    const tx = xdr.TransactionEnvelope.fromXDR(
      envelope(send({ sendAsset: Asset.native(), destAsset: destination })),
      'base64',
    );
    const operation = (tx.value() as xdr.TransactionV1Envelope)
      .tx()
      .operations()[0] as xdr.Operation;
    (operation.body().value() as xdr.PathPaymentStrictSendOp).sendAmount(xdr.Int64.fromString('0'));
    const report = verifier.audit(tx.toXDR('base64'), {
      trustedAssets: [destination.toString()],
      snapshots: {
        quotes: [quote('native', destination.toString(), '1', '1')],
      },
    });

    expect(report.findings.map((item) => item.code)).toContain('path-payment/invalid-amount');
    expect(report.ok).toBe(false);
    expect(() =>
      verifier.audit(envelope(send({ sendAsset: Asset.native(), destAsset: destination })), {
        snapshots: {
          quotes: [quote('native', destination.toString(), '1', '0')],
        },
      }),
    ).toThrow('quote rateDenominator');
    expect(() =>
      verifier.audit(envelope(send({ sendAsset: Asset.native(), destAsset: destination })), {
        snapshots: {
          quotes: [quote('native', destination.toString(), 'not-an-integer')],
        },
      }),
    ).toThrow('quote rateNumerator must be an integer string');

    const receiveXdr = xdr.TransactionEnvelope.fromXDR(
      envelope(receive({ sendAsset: Asset.native(), destAsset: destination })),
      'base64',
    );
    const receiveOperation = (receiveXdr.value() as xdr.TransactionV1Envelope)
      .tx()
      .operations()[0] as xdr.Operation;
    const receiveValue = receiveOperation.body().value() as xdr.PathPaymentStrictReceiveOp;
    receiveValue.sendMax(xdr.Int64.fromString('0'));
    receiveValue.destAmount(xdr.Int64.fromString('0'));
    const invalidReceive = verifier.audit(receiveXdr.toXDR('base64'));
    expect(invalidReceive.findings.map((item) => item.code)).toContain(
      'path-payment/invalid-amount',
    );
  });

  it('rejects malformed XDR and ignores envelopes without path payments', () => {
    expect(() => verifier.audit('invalid')).toThrow('Invalid transaction envelope XDR');
    const ordinary = envelope(
      Operation.payment({
        destination: Keypair.random().publicKey(),
        asset: Asset.native(),
        amount: '1',
      }) as ReturnType<typeof Operation.pathPaymentStrictSend>,
    );
    expect(verifier.audit(ordinary).operations).toEqual([]);
  });
});

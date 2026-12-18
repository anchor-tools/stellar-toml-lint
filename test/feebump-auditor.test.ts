import { describe, expect, it } from 'vitest';
import {
  Account,
  Keypair,
  Networks,
  Operation,
  TransactionBuilder,
  xdr,
} from '@stellar/stellar-base';
import { FeeBumpEnvelopeAuditor, auditFeeBumpEnvelope } from '../src/horizon/feeBumpAuditor.js';

const NETWORK = Networks.TESTNET;

function buildFeeBump(
  options: {
    innerFee?: string;
    baseFee?: string;
    innerSigner?: Keypair;
    outerSigner?: Keypair;
    signInner?: boolean;
    signOuter?: boolean;
    operations?: number;
  } = {},
) {
  const user = options.innerSigner ?? Keypair.random();
  const sponsor = options.outerSigner ?? Keypair.random();
  const operationCount = options.operations ?? 1;
  const builder = new TransactionBuilder(new Account(user.publicKey(), '1'), {
    fee: options.innerFee ?? '100',
    networkPassphrase: NETWORK,
  });
  for (let i = 0; i < operationCount; i++) {
    builder.addOperation(Operation.bumpSequence({ bumpTo: String(i + 2) }));
  }
  const inner = builder.setTimeout(300).build();
  if (options.signInner !== false) inner.sign(user);
  const bump = TransactionBuilder.buildFeeBumpTransaction(
    sponsor,
    options.baseFee ?? '200',
    inner,
    NETWORK,
  );
  if (options.signOuter !== false) bump.sign(sponsor);
  return { bump, inner, user, sponsor, xdr: bump.toXDR() };
}

describe('FeeBumpEnvelopeAuditor', () => {
  it('accepts a valid signed fee bump and decodes both layers', () => {
    const { xdr: envelope, bump, user, sponsor } = buildFeeBump();
    const result = auditFeeBumpEnvelope(envelope, { networkPassphrase: NETWORK });

    expect(result.ok).toBe(true);
    expect(result.findings).toEqual([]);
    expect(result.decoded).toMatchObject({
      outerFeeStroops: bump.fee,
      innerFeeStroops: '100',
      opCount: 1,
      feeSource: sponsor.publicKey(),
      innerSource: user.publicKey(),
      outerHash: bump.hash().toString('hex'),
      innerHash: bump.innerTransaction.hash().toString('hex'),
      outerSignatures: { total: 1, valid: 1, invalid: 0, unverified: 0 },
      innerSignatures: { total: 1, valid: 1, invalid: 0, unverified: 0 },
    });
  });

  it('accepts an equal effective fee per operation (CAP-15 N+1 rule)', () => {
    const { xdr: envelope } = buildFeeBump({ innerFee: '100', baseFee: '100' });
    const result = auditFeeBumpEnvelope(envelope, { networkPassphrase: NETWORK });
    expect(result.ok).toBe(true);
  });

  it('reports a fee bump with insufficient outer fee', () => {
    const { xdr: envelope } = buildFeeBump();
    const parsed = xdr.TransactionEnvelope.fromXDR(envelope, 'base64');
    const feeBumpEnvelope = parsed.value() as xdr.FeeBumpTransactionEnvelope;
    feeBumpEnvelope.tx().fee(xdr.Int64.fromString('100'));
    const mutated = parsed.toXDR('base64');

    const result = auditFeeBumpEnvelope(mutated, { networkPassphrase: NETWORK });
    expect(result.ok).toBe(false);
    expect(result.findings.map((f) => f.code)).toContain('feebump/insufficient-fee');
  });

  it('flags fees above the XLM safety cap and likely stroop mistakes', () => {
    const { xdr: envelope } = buildFeeBump({ baseFee: '600000000' });
    const result = auditFeeBumpEnvelope(envelope, {
      networkPassphrase: NETWORK,
      maxFeeXlm: '10',
    });
    expect(result.findings).toContainEqual(
      expect.objectContaining({ code: 'feebump/fee-exceeds-max', severity: 'error' }),
    );

    const mistake = auditFeeBumpEnvelope(envelope, {
      networkPassphrase: NETWORK,
      maxFeeXlm: '0.00001',
    });
    expect(mistake.findings.find((f) => f.code === 'feebump/fee-exceeds-max')?.message).toContain(
      'stroop-vs-XLM',
    );
  });

  it('does not label a normal cap breach as a stroop mistake', () => {
    const { xdr: envelope } = buildFeeBump({ baseFee: '600000000' });
    const result = auditFeeBumpEnvelope(envelope, {
      networkPassphrase: NETWORK,
      maxFeeXlm: '0.001',
    });
    expect(
      result.findings.find((f) => f.code === 'feebump/fee-exceeds-max')?.message,
    ).not.toContain('stroop-vs-XLM');
  });

  it('accepts fractional and dotted maxFeeXlm values', () => {
    const { xdr: envelope } = buildFeeBump();
    expect(
      auditFeeBumpEnvelope(envelope, { networkPassphrase: NETWORK, maxFeeXlm: '.0001' }).ok,
    ).toBe(true);
    expect(auditFeeBumpEnvelope(envelope, { networkPassphrase: NETWORK, maxFeeXlm: 0 }).ok).toBe(
      false,
    );
    expect(() =>
      auditFeeBumpEnvelope(envelope, { networkPassphrase: NETWORK, maxFeeXlm: 'nope' }),
    ).toThrow('Invalid maxFeeXlm');
    expect(() =>
      auditFeeBumpEnvelope(envelope, { networkPassphrase: NETWORK, maxFeeXlm: '1.12345678' }),
    ).toThrow('decimal places');
  });

  it('reports missing outer signature', () => {
    const { xdr: envelope } = buildFeeBump({ signOuter: false });
    const result = auditFeeBumpEnvelope(envelope, { networkPassphrase: NETWORK });
    expect(result.findings).toContainEqual(
      expect.objectContaining({ code: 'feebump/missing-outer-signature' }),
    );
  });

  it('reports missing fee-source signature and unverified outer signer', () => {
    const { xdr: envelope } = buildFeeBump();
    const parsed = xdr.TransactionEnvelope.fromXDR(envelope, 'base64');
    const feeBumpEnvelope = parsed.value() as xdr.FeeBumpTransactionEnvelope;
    const other = Keypair.random();
    feeBumpEnvelope.signatures([other.signDecorated(Buffer.alloc(32, 1))]);

    const result = auditFeeBumpEnvelope(parsed.toXDR('base64'), {
      networkPassphrase: NETWORK,
    });
    expect(result.findings.map((f) => f.code)).toEqual(
      expect.arrayContaining([
        'feebump/missing-fee-source-signature',
        'feebump/unverified-outer-signature',
      ]),
    );
  });

  it('reports unverified outer signature with a valid unknown signer key', () => {
    const { bump } = buildFeeBump({ signOuter: false });
    const extra = Keypair.random();
    bump.sign(extra);
    const result = auditFeeBumpEnvelope(bump.toXDR(), { networkPassphrase: NETWORK });
    expect(result.findings.map((f) => f.code)).toContain('feebump/unverified-outer-signature');
    expect(result.findings.map((f) => f.code)).toContain('feebump/missing-fee-source-signature');
  });

  it('reports missing inner signature', () => {
    const { xdr: envelope } = buildFeeBump({ signInner: false });
    const result = auditFeeBumpEnvelope(envelope, { networkPassphrase: NETWORK });
    expect(result.findings).toContainEqual(
      expect.objectContaining({ code: 'feebump/missing-inner-signature' }),
    );
  });

  it('detects tampered outer and inner signatures', () => {
    for (const layer of ['outer', 'inner'] as const) {
      const { xdr: envelope } = buildFeeBump();
      const parsed = xdr.TransactionEnvelope.fromXDR(envelope, 'base64');
      const feeBumpEnvelope = parsed.value() as xdr.FeeBumpTransactionEnvelope;
      if (layer === 'outer') {
        const sig = feeBumpEnvelope.signatures()[0] as xdr.DecoratedSignature;
        feeBumpEnvelope.signatures([
          new xdr.DecoratedSignature({
            hint: sig.hint(),
            signature: Buffer.alloc(64, 7),
          }),
        ]);
      } else {
        const innerEnvelope = feeBumpEnvelope.tx().innerTx().v1();
        const sig = innerEnvelope.signatures()[0] as xdr.DecoratedSignature;
        innerEnvelope.signatures([
          new xdr.DecoratedSignature({
            hint: sig.hint(),
            signature: Buffer.alloc(64, 9),
          }),
        ]);
      }
      const result = auditFeeBumpEnvelope(parsed.toXDR('base64'), {
        networkPassphrase: NETWORK,
      });
      expect(result.ok).toBe(false);
      expect(result.findings.map((f) => f.code)).toContain(
        layer === 'outer' ? 'feebump/invalid-outer-signature' : 'feebump/invalid-inner-signature',
      );
    }
  });

  it('reports missing inner source signature and unverified inner signer', () => {
    const { xdr: envelope, inner } = buildFeeBump();
    const outsider = Keypair.random();
    const parsed = xdr.TransactionEnvelope.fromXDR(envelope, 'base64');
    const feeBumpEnvelope = parsed.value() as xdr.FeeBumpTransactionEnvelope;
    feeBumpEnvelope
      .tx()
      .innerTx()
      .v1()
      .signatures([outsider.signDecorated(inner.hash())]);
    const result = auditFeeBumpEnvelope(parsed.toXDR('base64'), {
      networkPassphrase: NETWORK,
    });
    expect(result.findings.map((f) => f.code)).toContain('feebump/missing-inner-source-signature');
    expect(result.findings.map((f) => f.code)).toContain('feebump/unverified-inner-signature');
  });

  it('accepts extra signer keys supplied by the caller', () => {
    const extra = Keypair.random();
    const { xdr: envelope } = buildFeeBump();
    const parsed = xdr.TransactionEnvelope.fromXDR(envelope, 'base64');
    const feeBumpEnvelope = parsed.value() as xdr.FeeBumpTransactionEnvelope;
    feeBumpEnvelope.tx().innerTx(); // keep envelope intact
    const result = auditFeeBumpEnvelope(envelope, {
      networkPassphrase: NETWORK,
      signerKeys: [extra.publicKey(), 'not-a-key'],
    });
    expect(result.ok).toBe(true);
  });

  it('cross-checks the fee source against stellar.toml sponsor accounts', () => {
    const { xdr: envelope, sponsor } = buildFeeBump();
    const good = auditFeeBumpEnvelope(envelope, {
      networkPassphrase: NETWORK,
      toml: { SIGNING_KEY: sponsor.publicKey(), ACCOUNTS: [] },
    });
    expect(good.ok).toBe(true);

    const listed = auditFeeBumpEnvelope(envelope, {
      networkPassphrase: NETWORK,
      toml: { ACCOUNTS: [sponsor.publicKey()] },
    });
    expect(listed.ok).toBe(true);

    const custom = auditFeeBumpEnvelope(envelope, {
      networkPassphrase: NETWORK,
      toml: { FEE_BUMP_SPONSORS: [sponsor.publicKey()] },
    });
    expect(custom.ok).toBe(true);

    const bad = auditFeeBumpEnvelope(envelope, {
      networkPassphrase: NETWORK,
      toml: { SIGNING_KEY: Keypair.random().publicKey() },
    });
    expect(bad.findings).toContainEqual(
      expect.objectContaining({ code: 'feebump/fee-source-not-declared', severity: 'error' }),
    );

    const explicit = auditFeeBumpEnvelope(envelope, {
      networkPassphrase: NETWORK,
      sponsorAccounts: [sponsor.publicKey()],
    });
    expect(explicit.ok).toBe(true);
  });

  it('ignores non-account toml fields and invalid account keys', () => {
    const { xdr: envelope } = buildFeeBump();
    const result = auditFeeBumpEnvelope(envelope, {
      networkPassphrase: NETWORK,
      toml: { ACCOUNTS: [123, null], SIGNING_KEY: Keypair.random().publicKey() },
    });
    expect(result.ok).toBe(false);
  });

  it('rejects malformed XDR and non-fee-bump envelopes', () => {
    expect(() => auditFeeBumpEnvelope('not-xdr')).toThrow('Invalid transaction envelope XDR');
    const user = Keypair.random();
    const inner = new TransactionBuilder(new Account(user.publicKey(), '1'), {
      fee: '100',
      networkPassphrase: NETWORK,
    })
      .addOperation(Operation.bumpSequence({ bumpTo: '2' }))
      .setTimeout(30)
      .build();
    expect(() => auditFeeBumpEnvelope(inner.toXDR())).toThrow('ENVELOPE_TYPE_TX_FEE_BUMP');
  });

  it('flags a fee bump wrapping an inner transaction with no operations', () => {
    const user = Keypair.random();
    const sponsor = Keypair.random();
    const inner = new TransactionBuilder(new Account(user.publicKey(), '1'), {
      fee: '100',
      networkPassphrase: NETWORK,
    })
      .setTimeout(30)
      .build();
    inner.sign(user);
    const bump = TransactionBuilder.buildFeeBumpTransaction(sponsor, '200', inner, NETWORK);
    bump.sign(sponsor);
    const result = auditFeeBumpEnvelope(bump.toXDR(), { networkPassphrase: NETWORK });
    expect(result.findings.map((f) => f.code)).toContain('feebump/invalid-operation-count');
  });

  it('supports constructor defaults and verify helper', () => {
    const { xdr: envelope } = buildFeeBump();
    const auditor = new FeeBumpEnvelopeAuditor({ networkPassphrase: NETWORK });
    expect(auditor.verify(envelope)).toBe(true);
    expect(auditor.audit(envelope).ok).toBe(true);
    expect(new FeeBumpEnvelopeAuditor().verify(envelope, { networkPassphrase: NETWORK })).toBe(
      true,
    );
  });
});

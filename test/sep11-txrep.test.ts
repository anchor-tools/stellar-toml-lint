import { describe, expect, it } from 'vitest';
import {
  Account,
  Asset,
  Claimant,
  Keypair,
  Networks,
  Operation,
  TransactionBuilder,
} from '@stellar/stellar-base';
import { Sep11TxrepEngine, Sep11TxrepError } from '../src/protocols/sep11Txrep.js';

function transaction(
  operations: Parameters<TransactionBuilder['addOperation']>[0][],
  network = Networks.TESTNET,
) {
  const source = Keypair.random();
  const builder = new TransactionBuilder(new Account(source.publicKey(), '1'), {
    fee: '100',
    networkPassphrase: network,
  });
  for (const operation of operations) builder.addOperation(operation);
  return builder.setTimeout(30).build();
}

describe('Sep11TxrepEngine', () => {
  it('round-trips Payment and issued assets losslessly', () => {
    const source = Keypair.random();
    const issuer = Keypair.random();
    const destination = Keypair.random();
    const tx = new TransactionBuilder(new Account(source.publicKey(), '1'), {
      fee: '100',
      networkPassphrase: Networks.TESTNET,
    })
      .addOperation(
        Operation.payment({
          destination: destination.publicKey(),
          asset: new Asset('USD', issuer.publicKey()),
          amount: '1.2500000',
        }),
      )
      .setTimeout(30)
      .build();
    const xdrInput = tx.toEnvelope().toXDR('base64');
    const engine = new Sep11TxrepEngine({ networkPassphrase: Networks.TESTNET });
    const txrep = engine.encodeXdr(xdrInput);

    expect(txrep).toContain('tx.operations[0].body.type: PAYMENT');
    expect(txrep).toContain(`tx.operations[0].body.paymentOp.asset: USD:${issuer.publicKey()}`);
    expect(engine.verifyRoundTrip(xdrInput).ok).toBe(true);
  });

  it('round-trips SetOptions, ManageData, and claimable balance operations', () => {
    const source = Keypair.random();
    const claimant = Keypair.random();
    const balanceId = new Claimant(claimant.publicKey());
    const tx = new TransactionBuilder(new Account(source.publicKey(), '1'), {
      fee: '200',
      networkPassphrase: Networks.TESTNET,
    })
      .addOperation(
        Operation.setOptions({
          inflationDest: source.publicKey(),
          homeDomain: 'example.com',
          masterWeight: 1,
          lowThreshold: 1,
          medThreshold: 2,
          highThreshold: 2,
        }),
      )
      .addOperation(Operation.manageData({ name: 'audit', value: Buffer.from([1, 2, 3]) }))
      .addOperation(
        Operation.createClaimableBalance({
          asset: Asset.native(),
          amount: '10',
          claimants: [balanceId],
        }),
      )
      .setTimeout(30)
      .build();
    const xdrInput = tx.toEnvelope().toXDR('base64');
    const engine = new Sep11TxrepEngine({ networkPassphrase: Networks.TESTNET });

    expect(engine.verifyRoundTrip(xdrInput).ok).toBe(true);
  });

  it('round-trips FeeBump envelopes', () => {
    const inner = transaction([Operation.bumpSequence({ bumpTo: '2' })]);
    const outer = Keypair.random();
    const feeBump = TransactionBuilder.buildFeeBumpTransaction(
      outer,
      '200',
      inner,
      Networks.TESTNET,
    );
    const xdrInput = feeBump.toEnvelope().toXDR('base64');
    const engine = new Sep11TxrepEngine({ networkPassphrase: Networks.TESTNET });
    const txrep = engine.encodeXdr(xdrInput);

    expect(txrep).toContain('type: ENVELOPE_TYPE_TX_FEE_BUMP');
    expect(txrep).toContain('feeBump.tx.innerTx.type: ENVELOPE_TYPE_TX');
    expect(engine.verifyRoundTrip(xdrInput).ok).toBe(true);
  });

  it('rejects syntax, unknown fields, and integer overflow', () => {
    const engine = new Sep11TxrepEngine();
    expect(() => engine.parse('not a field')).toThrow(Sep11TxrepError);
    expect(() =>
      engine.parse(
        [
          'type: ENVELOPE_TYPE_TX',
          'tx.sourceAccount: GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF',
          'tx.fee: 100',
          'tx.seqNum: 18446744073709551616',
        ].join('\n'),
      ),
    ).toThrow(Sep11TxrepError);
  });

  it('validates signing keys and asset issuers against stellar.toml', () => {
    const engine = new Sep11TxrepEngine({ networkPassphrase: Networks.TESTNET });
    const source = Keypair.random();
    const issuer = Keypair.random();
    const tx = new TransactionBuilder(new Account(source.publicKey(), '1'), {
      fee: '100',
      networkPassphrase: Networks.TESTNET,
    })
      .addOperation(
        Operation.payment({
          destination: source.publicKey(),
          asset: new Asset('USD', issuer.publicKey()),
          amount: '1',
        }),
      )
      .setTimeout(30)
      .build();
    const txrep = engine.encodeXdr(tx.toEnvelope().toXDR('base64'));
    const report = engine.validateAgainstToml(txrep, {
      SIGNING_KEY: source.publicKey(),
      CURRENCIES: [{ issuer: issuer.publicKey() }],
    });

    expect(report.ok).toBe(true);
  });
});

import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import {
  Account,
  Asset,
  FeeBumpTransaction,
  Keypair,
  MuxedAccount,
  Networks,
  Operation,
  Transaction,
  TransactionBuilder,
  xdr,
} from '@stellar/stellar-base';
import AmmDepositWithdrawSimulatorDefault, {
  AmmDepositWithdrawSimulator,
  BPS_SCALE,
  DEFAULT_HORIZON,
  INT64_MAX,
  LIQUIDITY_POOL_DEPOSIT_BAD_PRICE,
  LIQUIDITY_POOL_DEPOSIT_MALFORMED,
  LIQUIDITY_POOL_DEPOSIT_POOL_FULL,
  LIQUIDITY_POOL_DEPOSIT_SUCCESS,
  LIQUIDITY_POOL_WITHDRAW_MALFORMED,
  LIQUIDITY_POOL_WITHDRAW_SUCCESS,
  LIQUIDITY_POOL_WITHDRAW_UNDERFUNDED,
  LIQUIDITY_POOL_WITHDRAW_UNDER_MINIMUM,
  UNCONSTRAINED_PRICE_BOUND,
  ceilDiv,
  comparePrice,
  computeDepositAmounts,
  computePriceToleranceBps,
  computeWithdrawalAmounts,
  decodeLiquidityPoolOps,
  fetchLiquidityPoolState,
  floorDiv,
  integerSqrt,
  isUnconstrainedMaxPrice,
  isUnconstrainedMinPrice,
  isqrt,
  normalizePoolState,
  parseAmount,
  parsePoolSnapshot,
  reducePrice,
  renderAmmReport,
  simulateLiquidityPoolDeposit,
  simulateLiquidityPoolOp,
  simulateLiquidityPoolWithdraw,
  stroopsToDecimal,
  type AmmDepositReport,
  type AmmWithdrawReport,
  type DecodedLiquidityPoolDepositOp,
  type DecodedLiquidityPoolWithdrawOp,
  type LiquidityPoolState,
} from '../../src/classic/ammDepositWithdrawSimulator.js';

const run = promisify(execFile);
const here = dirname(fileURLToPath(import.meta.url));
const CLI = join(here, '..', '..', 'dist', 'cli.js');
const PASS = Networks.TESTNET;
const POOL_ID = 'ab'.repeat(32);
const OTHER_POOL_ID = 'cd'.repeat(32);

const kp = (n: number) => Keypair.fromRawEd25519Seed(Buffer.alloc(32, n));
const SOURCE = kp(1).publicKey();
const OP_SOURCE = kp(2).publicKey();
const FEE_SOURCE = kp(3).publicKey();

function depositEnvelope(
  overrides: {
    opSource?: string;
    muxed?: boolean;
    poolId?: string;
    maxAmountA?: string;
    maxAmountB?: string;
    minPrice?: { n: number; d: number };
    maxPrice?: { n: number; d: number };
    second?: 'deposit' | 'withdraw';
  } = {},
): string {
  const sourceAccount = overrides.muxed
    ? new MuxedAccount(new Account(SOURCE, '1'), '12345')
    : new Account(SOURCE, '1');
  const builder = new TransactionBuilder(sourceAccount, {
    fee: '100',
    networkPassphrase: PASS,
  }).addOperation(
    Operation.liquidityPoolDeposit({
      liquidityPoolId: overrides.poolId ?? POOL_ID,
      maxAmountA: overrides.maxAmountA ?? '10',
      maxAmountB: overrides.maxAmountB ?? '20',
      minPrice: overrides.minPrice ?? { n: 1, d: 3 },
      maxPrice: overrides.maxPrice ?? { n: 5, d: 2 },
      ...(overrides.opSource !== undefined ? { source: overrides.opSource } : {}),
    }),
  );
  if (overrides.second === 'withdraw') {
    builder.addOperation(
      Operation.liquidityPoolWithdraw({
        liquidityPoolId: overrides.poolId ?? POOL_ID,
        amount: '5',
        minAmountA: '1',
        minAmountB: '2',
      }),
    );
  } else if (overrides.second === 'deposit') {
    builder.addOperation(
      Operation.liquidityPoolDeposit({
        liquidityPoolId: overrides.poolId ?? POOL_ID,
        maxAmountA: '1',
        maxAmountB: '2',
        minPrice: { n: 1, d: 100 },
        maxPrice: { n: 100, d: 1 },
      }),
    );
  }
  return builder.setTimeout(0).build().toXDR();
}

function withdrawEnvelope(
  overrides: {
    poolId?: string;
    amount?: string;
    minAmountA?: string;
    minAmountB?: string;
    secondDeposit?: boolean;
  } = {},
): string {
  const builder = new TransactionBuilder(new Account(SOURCE, '1'), {
    fee: '100',
    networkPassphrase: PASS,
  }).addOperation(
    Operation.liquidityPoolWithdraw({
      liquidityPoolId: overrides.poolId ?? POOL_ID,
      amount: overrides.amount ?? '5',
      minAmountA: overrides.minAmountA ?? '1',
      minAmountB: overrides.minAmountB ?? '2',
    }),
  );
  if (overrides.secondDeposit === true) {
    builder.addOperation(
      Operation.liquidityPoolDeposit({
        liquidityPoolId: overrides.poolId ?? POOL_ID,
        maxAmountA: '10',
        maxAmountB: '20',
        minPrice: { n: 1, d: 3 },
        maxPrice: { n: 5, d: 2 },
      }),
    );
  }
  return builder.setTimeout(0).build().toXDR();
}

function v0EnvelopeFrom(v1Envelope: string): string {
  const envelope = xdr.TransactionEnvelope.fromXDR(v1Envelope, 'base64');
  const operation = envelope.v1().tx().operations()[0];
  if (operation === undefined) throw new Error('missing operation');
  const transaction = new xdr.TransactionV0({
    sourceAccountEd25519: kp(1).rawPublicKey(),
    fee: 100,
    seqNum: xdr.Int64.fromString('1'),
    timeBounds: null,
    memo: xdr.Memo.memoNone(),
    operations: [operation],
    ext: new xdr.TransactionV0Ext(0),
  });
  return xdr.TransactionEnvelope.envelopeTypeTxV0(
    new xdr.TransactionV0Envelope({ tx: transaction, signatures: [] }),
  ).toXDR('base64');
}

function feeBumpEnvelopeFrom(v1Envelope: string): string {
  const inner = TransactionBuilder.fromXDR(v1Envelope, PASS);
  if (inner instanceof FeeBumpTransaction || !(inner instanceof Transaction)) {
    throw new Error('expected transaction');
  }
  return TransactionBuilder.buildFeeBumpTransaction(FEE_SOURCE, '200', inner, PASS).toXDR();
}

function depositOp(
  overrides: Partial<DecodedLiquidityPoolDepositOp> = {},
): DecodedLiquidityPoolDepositOp {
  return {
    type: 'liquidityPoolDeposit',
    operationIndex: 0,
    source: SOURCE,
    liquidityPoolId: POOL_ID,
    maxAmountA: 100n,
    maxAmountB: 200n,
    minPrice: { n: 1n, d: 4n },
    maxPrice: { n: 3n, d: 4n },
    ...overrides,
  };
}

function withdrawOp(
  overrides: Partial<DecodedLiquidityPoolWithdrawOp> = {},
): DecodedLiquidityPoolWithdrawOp {
  return {
    type: 'liquidityPoolWithdraw',
    operationIndex: 0,
    source: SOURCE,
    liquidityPoolId: POOL_ID,
    amount: 25n,
    minAmountA: 20n,
    minAmountB: 40n,
    ...overrides,
  };
}

function pool(overrides: Partial<LiquidityPoolState> = {}): LiquidityPoolState {
  return {
    liquidityPoolId: POOL_ID,
    reserveA: 100n,
    reserveB: 200n,
    totalPoolShares: 100n,
    ...overrides,
  };
}

const codes = (report: { findings: { code: string; severity: string; id: string }[] }) =>
  report.findings.map((finding) => `${finding.severity}:${finding.code}:${finding.id}`);

describe('CAP-38 integer helpers', () => {
  it('computes floor square roots exactly', () => {
    expect(isqrt(0n)).toBe(0n);
    expect(isqrt(1n)).toBe(1n);
    expect(isqrt(2n)).toBe(1n);
    expect(isqrt(3n)).toBe(1n);
    expect(isqrt(4n)).toBe(2n);
    expect(isqrt(15n)).toBe(3n);
    expect(isqrt(16n)).toBe(4n);
    expect(isqrt(17n)).toBe(4n);
    expect(integerSqrt(1n << 126n)).toBe(1n << 63n);
    const huge = (1n << 100n) + 123456789n;
    const root = isqrt(huge);
    expect(root * root <= huge).toBe(true);
    expect((root + 1n) * (root + 1n) > huge).toBe(true);
    expect(() => isqrt(-1n)).toThrow(/negative/);
  });

  it('floors and ceils signed divisions', () => {
    expect(floorDiv(7n, 3n)).toBe(2n);
    expect(floorDiv(-7n, 3n)).toBe(-3n);
    expect(floorDiv(7n, -3n)).toBe(-3n);
    expect(floorDiv(-6n, 3n)).toBe(-2n);
    expect(ceilDiv(7n, 3n)).toBe(3n);
    expect(ceilDiv(-7n, 3n)).toBe(-2n);
    expect(ceilDiv(6n, 3n)).toBe(2n);
    expect(ceilDiv(7n, -3n)).toBe(-2n);
    expect(ceilDiv(-7n, -3n)).toBe(3n);
    expect(() => floorDiv(1n, 0n)).toThrow(/zero/);
    expect(() => ceilDiv(1n, 0n)).toThrow(/zero/);
  });

  it('reduces and compares rational prices', () => {
    expect(reducePrice({ n: 2n, d: 4n })).toEqual({ n: 1n, d: 2n });
    expect(reducePrice({ n: 0n, d: 5n })).toEqual({ n: 0n, d: 1n });
    expect(reducePrice({ n: 3n, d: -6n })).toEqual({ n: -1n, d: 2n });
    expect(reducePrice({ n: -2n, d: 4n })).toEqual({ n: -1n, d: 2n });
    expect(comparePrice({ n: 1n, d: 2n }, { n: 2n, d: 4n })).toBe(0);
    expect(comparePrice({ n: 1n, d: 3n }, { n: 1n, d: 2n })).toBe(-1);
    expect(comparePrice({ n: 2n, d: 3n }, { n: 1n, d: 2n })).toBe(1);
  });

  it('classifies unconstrained price bounds', () => {
    expect(UNCONSTRAINED_PRICE_BOUND).toBe(1_000_000n);
    expect(isUnconstrainedMinPrice({ n: 1n, d: 1_000_000n })).toBe(true);
    expect(isUnconstrainedMinPrice({ n: 1n, d: 999_999n })).toBe(false);
    expect(isUnconstrainedMinPrice({ n: 0n, d: 1n })).toBe(true);
    expect(isUnconstrainedMinPrice({ n: 1n, d: 0n })).toBe(true);
    expect(isUnconstrainedMaxPrice({ n: 1_000_000n, d: 1n })).toBe(true);
    expect(isUnconstrainedMaxPrice({ n: 999_999n, d: 1n })).toBe(false);
    expect(isUnconstrainedMaxPrice({ n: 1n, d: 0n })).toBe(true);
  });

  it('computes exact tolerance in basis points', () => {
    expect(BPS_SCALE).toBe(10_000n);
    const tolerance = computePriceToleranceBps(
      { n: 1n, d: 1n },
      { n: 1n, d: 2n },
      { n: 2n, d: 1n },
    );
    expect(tolerance).toEqual({ lower: 5000n, upper: 10000n, band: 15000n });
    const rounded = computePriceToleranceBps({ n: 1n, d: 3n }, { n: 1n, d: 4n }, { n: 1n, d: 2n });
    expect(rounded.lower).toBe(2500n);
    expect(rounded.upper).toBe(5000n);
    expect(rounded.band).toBe(7500n);
    const outside = computePriceToleranceBps({ n: 2n, d: 1n }, { n: 3n, d: 1n }, { n: 4n, d: 1n });
    expect(outside.lower).toBe(-5000n);
    expect(outside.upper).toBe(10000n);
    expect(() =>
      computePriceToleranceBps({ n: 0n, d: 1n }, { n: 1n, d: 1n }, { n: 1n, d: 1n }),
    ).toThrow();
    expect(() =>
      computePriceToleranceBps({ n: 1n, d: 1n }, { n: 0n, d: 1n }, { n: 1n, d: 1n }),
    ).toThrow();
    expect(() =>
      computePriceToleranceBps({ n: 1n, d: 1n }, { n: 1n, d: 1n }, { n: 1n, d: 0n }),
    ).toThrow();
  });

  it('computes deposit share minting and deposit amounts for an empty pool', () => {
    expect(computeDepositAmounts(10n, 20n, 0n, 0n, 0n)).toEqual({
      amountA: 10n,
      amountB: 20n,
      shares: 14n,
    });
    expect(computeDepositAmounts(3n, 5n, 0n, 0n, 0n).shares).toBe(3n);
    expect(() => computeDepositAmounts(0n, 5n, 0n, 0n, 0n)).toThrow(/positive/);
  });

  it('computes proportional deposit amounts for a non-empty pool', () => {
    const result = computeDepositAmounts(300n, 500n, 1_000n, 2_000n, 700n);
    expect(result).toEqual({ amountA: 250n, amountB: 500n, shares: 175n });
    const rounded = computeDepositAmounts(100n, 100n, 3n, 5n, 1n);
    expect(rounded).toEqual({ amountA: 60n, amountB: 100n, shares: 20n });
    expect(computeDepositAmounts(100n, 100n, 2_000n, 1_000n, 700n)).toEqual({
      amountA: 100n,
      amountB: 50n,
      shares: 35n,
    });
    expect(() => computeDepositAmounts(100n, 100n, 0n, 5n, 1n)).toThrow(/positive/);
  });

  it('computes withdrawal payouts with floor rounding', () => {
    expect(computeWithdrawalAmounts(33n, 1_000n, 2_001n, 500n)).toEqual({
      amountA: 66n,
      amountB: 132n,
    });
    expect(() => computeWithdrawalAmounts(0n, 1n, 1n, 1n)).toThrow(/positive/);
    expect(() => computeWithdrawalAmounts(1n, -1n, 1n, 1n)).toThrow(/non-negative/);
    expect(() => computeWithdrawalAmounts(1n, 1n, 1n, 0n)).toThrow(/positive/);
    expect(() => computeWithdrawalAmounts(2n, 1n, 1n, 1n)).toThrow(/exceeds/);
  });

  it('parses and formats amounts without floating point math', () => {
    expect(parseAmount(123n)).toBe(123n);
    expect(parseAmount(123)).toBe(123n);
    expect(parseAmount('123')).toBe(123n);
    expect(parseAmount('0.0000001')).toBe(1n);
    expect(parseAmount('1.2345678')).toBe(12_345_678n);
    expect(parseAmount('-2.5000000')).toBe(-25_000_000n);
    expect(parseAmount('10.50')).toBe(105_000_000n);
    expect(() => parseAmount('1.12345678')).toThrow(/Invalid/);
    expect(() => parseAmount('abc')).toThrow(/Invalid/);
    expect(() => parseAmount(1.5)).toThrow(/integer/);
    expect(() => parseAmount(true as unknown as string)).toThrow(/expected/);
    expect(stroopsToDecimal(12_345_678n)).toBe('1.2345678');
    expect(stroopsToDecimal(-1n)).toBe('-0.0000001');
    expect(stroopsToDecimal(0n)).toBe('0.0000000');
  });

  it('normalizes pool state inputs', () => {
    const state = normalizePoolState({
      liquidityPoolId: POOL_ID,
      assetA: 'native',
      assetB: 'USDC:GABC',
      reserveA: '100',
      reserveB: '200.0000000',
      totalPoolShares: 50n,
    });
    expect(state).toEqual({
      liquidityPoolId: POOL_ID,
      assetA: 'native',
      assetB: 'USDC:GABC',
      reserveA: 100n,
      reserveB: 2_000_000_000n,
      totalPoolShares: 50n,
    });
    expect(normalizePoolState({ reserveA: 1n, reserveB: 2n, totalPoolShares: 3n })).toEqual({
      liquidityPoolId: '',
      reserveA: 1n,
      reserveB: 2n,
      totalPoolShares: 3n,
    });
  });
});

describe('transaction envelope decoding', () => {
  it('decodes LiquidityPoolDepositOp with raw price fractions and int64 stroops', () => {
    const envelope = depositEnvelope({ opSource: OP_SOURCE });
    const decoded = decodeLiquidityPoolOps(envelope);
    expect(decoded).toHaveLength(1);
    expect(decoded[0]).toEqual({
      type: 'liquidityPoolDeposit',
      operationIndex: 0,
      source: OP_SOURCE,
      liquidityPoolId: POOL_ID,
      maxAmountA: 100_000_000n,
      maxAmountB: 200_000_000n,
      minPrice: { n: 1n, d: 3n },
      maxPrice: { n: 5n, d: 2n },
    });
  });

  it('decodes LiquidityPoolWithdrawOp and keeps envelope operation indexes', () => {
    const builder = new TransactionBuilder(new Account(SOURCE, '1'), {
      fee: '100',
      networkPassphrase: PASS,
    })
      .addOperation(
        Operation.payment({
          destination: OP_SOURCE,
          asset: Asset.native(),
          amount: '1',
        }),
      )
      .addOperation(
        Operation.liquidityPoolWithdraw({
          liquidityPoolId: POOL_ID,
          amount: '5',
          minAmountA: '1',
          minAmountB: '2',
        }),
      );
    const envelope = builder.setTimeout(0).build().toXDR();
    const decoded = decodeLiquidityPoolOps(envelope);
    expect(decoded).toHaveLength(1);
    expect(decoded[0]).toEqual({
      type: 'liquidityPoolWithdraw',
      operationIndex: 1,
      source: SOURCE,
      liquidityPoolId: POOL_ID,
      amount: 50_000_000n,
      minAmountA: 10_000_000n,
      minAmountB: 20_000_000n,
    });
  });

  it('decodes multiple liquidity pool operations and muxed sources', () => {
    const muxed = new MuxedAccount(new Account(SOURCE, '1'), '12345');
    const envelope = depositEnvelope({ muxed: true, second: 'withdraw' });
    const decoded = decodeLiquidityPoolOps(envelope);
    expect(decoded).toHaveLength(2);
    expect(decoded[0]?.source).toBe(muxed.accountId());
    expect(decoded[0]?.type).toBe('liquidityPoolDeposit');
    expect(decoded[1]?.type).toBe('liquidityPoolWithdraw');
  });

  it('decodes v0 envelopes', () => {
    const envelope = v0EnvelopeFrom(depositEnvelope());
    const decoded = decodeLiquidityPoolOps(envelope);
    expect(decoded).toHaveLength(1);
    expect(decoded[0]?.source).toBe(SOURCE);
    expect(decoded[0]?.liquidityPoolId).toBe(POOL_ID);
  });

  it('decodes fee-bump envelopes using the inner transaction', () => {
    const envelope = feeBumpEnvelopeFrom(depositEnvelope());
    const decoded = decodeLiquidityPoolOps(envelope);
    expect(decoded).toHaveLength(1);
    expect(decoded[0]?.source).toBe(SOURCE);
    expect(decoded[0]?.type).toBe('liquidityPoolDeposit');
    const deposit = decoded[0] as DecodedLiquidityPoolDepositOp;
    expect(deposit.maxAmountA).toBe(100_000_000n);
  });

  it('returns an empty array when no liquidity pool operation exists', () => {
    const envelope = new TransactionBuilder(new Account(SOURCE, '1'), {
      fee: '100',
      networkPassphrase: PASS,
    })
      .addOperation(Operation.bumpSequence({ bumpTo: '5' }))
      .setTimeout(0)
      .build()
      .toXDR();
    expect(decodeLiquidityPoolOps(envelope)).toEqual([]);
  });

  it('rejects malformed envelopes', () => {
    expect(() => decodeLiquidityPoolOps('not-xdr')).toThrow(/Cannot decode/);
  });
});

describe('deposit simulation', () => {
  it('uses the operation pool id when the pool state omits it', () => {
    const report = simulateLiquidityPoolDeposit(
      depositOp({
        maxAmountA: 10n,
        maxAmountB: 20n,
        minPrice: { n: 1n, d: 4n },
        maxPrice: { n: 3n, d: 4n },
      }),
      { reserveA: 0n, reserveB: 0n, totalPoolShares: 0n },
    );
    expect(report.liquidityPoolId).toBe(POOL_ID);
    expect(report.pool.liquidityPoolId).toBe(POOL_ID);
    expect(report.resultingPool.liquidityPoolId).toBe(POOL_ID);
    expect(report.ok).toBe(true);
  });

  it('selects the smaller share calculation and handles one-sided share overflow', () => {
    const sharesASmaller = simulateLiquidityPoolDeposit(
      depositOp({
        maxAmountA: 1n,
        maxAmountB: 100n,
        minPrice: { n: 1n, d: 2n },
        maxPrice: { n: 2n, d: 1n },
      }),
      pool({ reserveA: 1n, reserveB: 1n, totalPoolShares: 1_000n }),
    );
    expect(sharesASmaller.sharesMinted).toBe('1000');
    expect(sharesASmaller.amountA).toBe('1');
    expect(sharesASmaller.amountB).toBe('1');
    expect(sharesASmaller.wouldSucceed).toBe(true);

    const sharesAValid = simulateLiquidityPoolDeposit(
      depositOp({
        maxAmountA: 1n,
        maxAmountB: INT64_MAX,
        minPrice: { n: 1n, d: 2n },
        maxPrice: { n: 2n, d: 1n },
      }),
      pool({
        reserveA: 1_000_000_000n,
        reserveB: 1n,
        totalPoolShares: 1_000_000_000n,
      }),
    );
    expect(sharesAValid.sharesMinted).toBe('1');
    expect(sharesAValid.amountA).toBe('1');
    expect(sharesAValid.amountB).toBe('1');
    expect(sharesAValid.wouldSucceed).toBe(true);

    const sharesBValid = simulateLiquidityPoolDeposit(
      depositOp({
        maxAmountA: INT64_MAX,
        maxAmountB: 1n,
        minPrice: { n: 1n, d: 2n },
        maxPrice: { n: 2n, d: 1n },
      }),
      pool({
        reserveA: 1n,
        reserveB: 1_000_000_000n,
        totalPoolShares: 1_000_000_000n,
      }),
    );
    expect(sharesBValid.sharesMinted).toBe('1');
    expect(sharesBValid.amountA).toBe('1');
    expect(sharesBValid.amountB).toBe('1');
    expect(sharesBValid.wouldSucceed).toBe(true);
  });

  it('simulates an initial deposit into an empty pool', () => {
    const report = simulateLiquidityPoolDeposit(
      depositOp({
        maxAmountA: 1_000_000_000n,
        maxAmountB: 2_000_000_000n,
        minPrice: { n: 1n, d: 3n },
        maxPrice: { n: 2n, d: 3n },
      }),
      { liquidityPoolId: POOL_ID, reserveA: 0n, reserveB: 0n, totalPoolShares: 0n },
    );
    expect(report.kind).toBe('liquidityPoolDeposit');
    expect(report.amountA).toBe('1000000000');
    expect(report.amountB).toBe('2000000000');
    expect(report.sharesMinted).toBe('1414213562');
    expect(report.depositPrice).toEqual({ n: '1', d: '2' });
    expect(report.spotPrice).toBeNull();
    expect(report.minPriceSatisfied).toBe(true);
    expect(report.maxPriceSatisfied).toBe(true);
    expect(report.priceInBounds).toBe(true);
    expect(report.spotPriceInBounds).toBeNull();
    expect(report.toleranceBps).toEqual({ lower: '3333', upper: '3333', band: '6666' });
    expect(report.wouldSucceed).toBe(true);
    expect(report.sandwichRisk).toBe(false);
    expect(report.ok).toBe(true);
    expect(report.resultCode).toBe(LIQUIDITY_POOL_DEPOSIT_SUCCESS);
    expect(report.findings).toEqual([]);
    expect(report.resultingPool.reserveA).toBe('1000000000');
    expect(report.resultingPool.reserveB).toBe('2000000000');
    expect(report.resultingPool.totalPoolShares).toBe('1414213562');
  });

  it('simulates a subsequent proportional deposit with floor shares and ceil amounts', () => {
    const report = simulateLiquidityPoolDeposit(
      depositOp({
        maxAmountA: 301n,
        maxAmountB: 501n,
        minPrice: { n: 500n, d: 1_001n },
        maxPrice: { n: 1n, d: 2n },
      }),
      pool({ reserveA: 1_001n, reserveB: 2_001n, totalPoolShares: 701n }),
    );
    expect(report.amountA).toBe('250');
    expect(report.amountB).toBe('500');
    expect(report.sharesMinted).toBe('175');
    expect(report.depositPrice).toEqual({ n: '1', d: '2' });
    expect(report.spotPrice).toEqual({ n: '1001', d: '2001' });
    expect(report.priceInBounds).toBe(true);
    expect(report.spotPriceInBounds).toBe(false);
    expect(report.toleranceBps).toEqual({ lower: '14', upper: '-5', band: '9' });
    expect(codes(report)).toEqual(['medium:SPOT_PRICE_OUT_OF_BOUNDS:spot-price-out-of-bounds']);
    expect(report.wouldSucceed).toBe(true);
    expect(report.ok).toBe(true);
    expect(report.resultingPool).toEqual({
      liquidityPoolId: POOL_ID,
      reserveA: '1251',
      reserveB: '2501',
      totalPoolShares: '876',
    });
  });

  it('matches CAP-38 floor/ceil rounding for an uneven pool', () => {
    const report = simulateLiquidityPoolDeposit(
      depositOp({
        maxAmountA: 100n,
        maxAmountB: 100n,
        minPrice: { n: 1n, d: 2n },
        maxPrice: { n: 2n, d: 3n },
      }),
      pool({ reserveA: 3n, reserveB: 5n, totalPoolShares: 1n }),
    );
    expect(report.amountA).toBe('60');
    expect(report.amountB).toBe('100');
    expect(report.sharesMinted).toBe('20');
    expect(report.priceInBounds).toBe(true);
    expect(report.resultCode).toBe(LIQUIDITY_POOL_DEPOSIT_SUCCESS);
  });

  it('flags an unconstrained deposit price band as a high sandwich risk', () => {
    const report = simulateLiquidityPoolDeposit(
      depositOp({
        maxAmountA: 1_000n,
        maxAmountB: 2_000n,
        minPrice: { n: 1n, d: 1_000_000n },
        maxPrice: { n: 1_000_000n, d: 1n },
      }),
      pool({ reserveA: 1_000n, reserveB: 2_000n, totalPoolShares: 500n }),
    );
    expect(report.wouldSucceed).toBe(true);
    expect(report.sandwichRisk).toBe(true);
    expect(report.ok).toBe(false);
    expect(report.resultCode).toBe(LIQUIDITY_POOL_DEPOSIT_SUCCESS);
    const sandwichFindings = report.findings.filter((finding) => finding.code === 'SANDWICH_RISK');
    expect(sandwichFindings.map((finding) => finding.id)).toEqual([
      'sandwich-unconstrained-min-price',
      'sandwich-unconstrained-max-price',
    ]);
    for (const finding of sandwichFindings) expect(finding.severity).toBe('high');
  });

  it('flags a single unconstrained price bound', () => {
    const minReport = simulateLiquidityPoolDeposit(
      depositOp({
        minPrice: { n: 1n, d: 2_000_000n },
        maxPrice: { n: 3n, d: 4n },
      }),
      pool(),
    );
    expect(minReport.sandwichRisk).toBe(true);
    expect(minReport.findings.some((f) => f.id === 'sandwich-unconstrained-min-price')).toBe(true);
    const maxReport = simulateLiquidityPoolDeposit(
      depositOp({
        minPrice: { n: 1n, d: 4n },
        maxPrice: { n: 2_000_000n, d: 1n },
      }),
      pool(),
    );
    expect(maxReport.sandwichRisk).toBe(true);
    expect(maxReport.findings.some((f) => f.id === 'sandwich-unconstrained-max-price')).toBe(true);
  });

  it('rejects a deposit whose computed price falls outside the bounds', () => {
    const report = simulateLiquidityPoolDeposit(
      depositOp({
        maxAmountA: 100n,
        maxAmountB: 100n,
        minPrice: { n: 2n, d: 1n },
        maxPrice: { n: 3n, d: 1n },
      }),
      pool({ reserveA: 100n, reserveB: 100n, totalPoolShares: 100n }),
    );
    expect(report.wouldSucceed).toBe(false);
    expect(report.ok).toBe(false);
    expect(report.resultCode).toBe(LIQUIDITY_POOL_DEPOSIT_BAD_PRICE);
    expect(report.priceInBounds).toBe(false);
    expect(codes(report)).toEqual([
      'high:LIQUIDITY_POOL_DEPOSIT_BAD_PRICE:deposit-price-out-of-bounds',
    ]);
    expect(report.resultingPool).toEqual(report.pool);
  });

  it('rejects malformed deposit bounds and amounts', () => {
    const report = simulateLiquidityPoolDeposit(
      depositOp({
        maxAmountA: 0n,
        maxAmountB: -1n,
        minPrice: { n: 0n, d: 1n },
        maxPrice: { n: 1n, d: 0n },
      }),
      pool(),
    );
    expect(report.wouldSucceed).toBe(false);
    expect(report.ok).toBe(false);
    expect(report.resultCode).toBe(LIQUIDITY_POOL_DEPOSIT_MALFORMED);
    expect(report.sandwichRisk).toBe(true);
    expect(codes(report)).toEqual(
      expect.arrayContaining([
        'high:LIQUIDITY_POOL_DEPOSIT_MALFORMED:invalid-min-price',
        'high:LIQUIDITY_POOL_DEPOSIT_MALFORMED:invalid-max-price',
        'high:LIQUIDITY_POOL_DEPOSIT_MALFORMED:invalid-max-amounts',
      ]),
    );
  });

  it('rejects inverted price bounds and excessive maximums', () => {
    const report = simulateLiquidityPoolDeposit(
      depositOp({
        maxAmountA: INT64_MAX + 1n,
        minPrice: { n: 3n, d: 1n },
        maxPrice: { n: 1n, d: 2n },
      }),
      pool(),
    );
    expect(report.resultCode).toBe(LIQUIDITY_POOL_DEPOSIT_MALFORMED);
    expect(codes(report)).toContain('high:LIQUIDITY_POOL_DEPOSIT_MALFORMED:inverted-price-bounds');
    expect(codes(report)).toContain('high:LIQUIDITY_POOL_DEPOSIT_MALFORMED:invalid-max-amounts');
  });

  it('flags zero-share rounding as BAD_PRICE', () => {
    const report = simulateLiquidityPoolDeposit(
      depositOp({
        maxAmountA: 1n,
        maxAmountB: 1n,
        minPrice: { n: 1n, d: 2n },
        maxPrice: { n: 1n, d: 1n },
      }),
      pool({ reserveA: 1_000n, reserveB: 2_000n, totalPoolShares: 100n }),
    );
    expect(report.amountA).toBe('0');
    expect(report.amountB).toBe('0');
    expect(report.sharesMinted).toBe('0');
    expect(report.depositPrice).toBeNull();
    expect(report.resultCode).toBe(LIQUIDITY_POOL_DEPOSIT_BAD_PRICE);
  });

  it('rejects a deposit that would overflow the pool', () => {
    const report = simulateLiquidityPoolDeposit(
      depositOp({
        maxAmountA: 2n,
        maxAmountB: 2n,
        minPrice: { n: 1n, d: 2n },
        maxPrice: { n: 2n, d: 1n },
      }),
      pool({
        reserveA: INT64_MAX,
        reserveB: INT64_MAX,
        totalPoolShares: INT64_MAX,
      }),
    );
    expect(report.resultCode).toBe(LIQUIDITY_POOL_DEPOSIT_POOL_FULL);
    expect(codes(report)).toContain('high:LIQUIDITY_POOL_DEPOSIT_POOL_FULL:deposit-pool-full');
  });

  it('handles deposit share and amount overflow paths', () => {
    const bothOverflow = simulateLiquidityPoolDeposit(
      depositOp({ maxAmountA: INT64_MAX, maxAmountB: INT64_MAX }),
      pool({ reserveA: 1n, reserveB: 1n, totalPoolShares: INT64_MAX }),
    );
    expect(codes(bothOverflow)).toContain(
      'high:LIQUIDITY_POOL_DEPOSIT_POOL_FULL:deposit-shares-overflow',
    );
    const oneOverflow = simulateLiquidityPoolDeposit(
      depositOp({
        maxAmountA: INT64_MAX,
        maxAmountB: 1n,
        maxPrice: { n: 100n, d: 1n },
      }),
      pool({ reserveA: 1n, reserveB: 1n, totalPoolShares: 1n }),
    );
    expect(oneOverflow.sharesMinted).toBe('1');
    expect(oneOverflow.amountA).toBe('1');
    const amountOverflow = simulateLiquidityPoolDeposit(
      depositOp({ maxAmountA: INT64_MAX, maxAmountB: 1n }),
      pool({ reserveA: 1n, reserveB: 1_000_000_000n, totalPoolShares: 1_000_000_000n }),
    );
    expect(amountOverflow.amountA).toBe('1');
    expect(amountOverflow.amountB).toBe('1');
    const sharesFull = simulateLiquidityPoolDeposit(
      depositOp({
        maxAmountA: 10n,
        maxAmountB: 10n,
        minPrice: { n: 1n, d: 2n },
        maxPrice: { n: 2n, d: 1n },
      }),
      pool({
        reserveA: 1_000n,
        reserveB: 1_000n,
        totalPoolShares: INT64_MAX - 10n,
      }),
    );
    expect(sharesFull.resultCode).toBe(LIQUIDITY_POOL_DEPOSIT_POOL_FULL);
    expect(codes(sharesFull)).toContain('high:LIQUIDITY_POOL_DEPOSIT_POOL_FULL:deposit-pool-full');
  });

  it('rejects invalid pool state', () => {
    const negative = simulateLiquidityPoolDeposit(depositOp(), pool({ reserveA: -1n }));
    expect(codes(negative)).toContain('high:INVALID_POOL_STATE:invalid-pool-state');
    const mismatched = simulateLiquidityPoolDeposit(
      depositOp(),
      pool({ reserveA: 0n, reserveB: 0n, totalPoolShares: 1n }),
    );
    expect(codes(mismatched)).toContain('high:INVALID_POOL_STATE:invalid-pool-state');
    const inconsistentEmpty = simulateLiquidityPoolDeposit(
      depositOp(),
      pool({ reserveA: 1n, reserveB: 0n, totalPoolShares: 0n }),
    );
    expect(codes(inconsistentEmpty)).toContain('high:INVALID_POOL_STATE:invalid-pool-state');
    expect(() =>
      simulateLiquidityPoolDeposit(depositOp(), pool({ liquidityPoolId: OTHER_POOL_ID })),
    ).toThrow(/Pool state is for/);
  });
});

describe('withdrawal simulation', () => {
  it('simulates a proportional withdrawal with floor payouts', () => {
    const report = simulateLiquidityPoolWithdraw(
      withdrawOp({ amount: 33n, minAmountA: 60n, minAmountB: 120n }),
      pool({ reserveA: 1_000n, reserveB: 2_001n, totalPoolShares: 500n }),
    );
    expect(report.kind).toBe('liquidityPoolWithdraw');
    expect(report.amountA).toBe('66');
    expect(report.amountB).toBe('132');
    expect(report.minAmountASatisfied).toBe(true);
    expect(report.minAmountBSatisfied).toBe(true);
    expect(report.toleranceBpsA).toBe('909');
    expect(report.toleranceBpsB).toBe('909');
    expect(report.wouldSucceed).toBe(true);
    expect(report.sandwichRisk).toBe(false);
    expect(report.ok).toBe(true);
    expect(report.resultCode).toBe(LIQUIDITY_POOL_WITHDRAW_SUCCESS);
    expect(report.resultingPool).toEqual({
      liquidityPoolId: POOL_ID,
      reserveA: '934',
      reserveB: '1869',
      totalPoolShares: '467',
    });
  });

  it('flags zero minimum withdraw amounts as high sandwich risks', () => {
    const report = simulateLiquidityPoolWithdraw(
      withdrawOp({ amount: 25n, minAmountA: 0n, minAmountB: 0n }),
      pool({ reserveA: 100n, reserveB: 200n, totalPoolShares: 100n }),
    );
    expect(report.amountA).toBe('25');
    expect(report.amountB).toBe('50');
    expect(report.wouldSucceed).toBe(true);
    expect(report.sandwichRisk).toBe(true);
    expect(report.ok).toBe(false);
    expect(report.resultCode).toBe(LIQUIDITY_POOL_WITHDRAW_SUCCESS);
    expect(report.toleranceBpsA).toBe('10000');
    expect(report.toleranceBpsB).toBe('10000');
    const sandwichFindings = report.findings.filter((finding) => finding.code === 'SANDWICH_RISK');
    expect(sandwichFindings.map((finding) => finding.id)).toEqual([
      'sandwich-zero-min-amount-a',
      'sandwich-zero-min-amount-b',
    ]);
    for (const finding of sandwichFindings) expect(finding.severity).toBe('high');
  });

  it('flags a single zero minimum withdraw amount', () => {
    const report = simulateLiquidityPoolWithdraw(
      withdrawOp({ amount: 25n, minAmountA: 0n, minAmountB: 1n }),
      pool({ reserveA: 100n, reserveB: 200n, totalPoolShares: 100n }),
    );
    expect(report.sandwichRisk).toBe(true);
    expect(codes(report)).toEqual(['high:SANDWICH_RISK:sandwich-zero-min-amount-a']);
  });

  it('rejects a withdrawal that rounds below the minimum', () => {
    const report = simulateLiquidityPoolWithdraw(
      withdrawOp({ amount: 33n, minAmountA: 67n, minAmountB: 133n }),
      pool({ reserveA: 1_000n, reserveB: 2_001n, totalPoolShares: 500n }),
    );
    expect(report.wouldSucceed).toBe(false);
    expect(report.ok).toBe(false);
    expect(report.resultCode).toBe(LIQUIDITY_POOL_WITHDRAW_UNDER_MINIMUM);
    expect(report.minAmountASatisfied).toBe(false);
    expect(report.minAmountBSatisfied).toBe(false);
    expect(report.toleranceBpsA).toBe('-152');
    expect(report.toleranceBpsB).toBe('-76');
    expect(codes(report)).toEqual([
      'high:LIQUIDITY_POOL_WITHDRAW_UNDER_MINIMUM:withdraw-below-minimum-a',
      'high:LIQUIDITY_POOL_WITHDRAW_UNDER_MINIMUM:withdraw-below-minimum-b',
    ]);
  });

  it('rejects malformed withdraw operations', () => {
    const report = simulateLiquidityPoolWithdraw(
      withdrawOp({ amount: 0n, minAmountA: -1n, minAmountB: -2n }),
      pool(),
    );
    expect(report.wouldSucceed).toBe(false);
    expect(report.resultCode).toBe(LIQUIDITY_POOL_WITHDRAW_MALFORMED);
    expect(codes(report)).toEqual(
      expect.arrayContaining([
        'high:LIQUIDITY_POOL_WITHDRAW_MALFORMED:invalid-withdraw-amount',
        'high:LIQUIDITY_POOL_WITHDRAW_MALFORMED:invalid-min-amount-a',
        'high:LIQUIDITY_POOL_WITHDRAW_MALFORMED:invalid-min-amount-b',
      ]),
    );
  });

  it('rejects withdrawals from an empty pool or above total shares', () => {
    const empty = simulateLiquidityPoolWithdraw(
      withdrawOp({ amount: 1n }),
      pool({ reserveA: 0n, reserveB: 0n, totalPoolShares: 0n }),
    );
    expect(empty.resultCode).toBe(LIQUIDITY_POOL_WITHDRAW_UNDERFUNDED);
    expect(codes(empty)).toContain('high:LIQUIDITY_POOL_WITHDRAW_UNDERFUNDED:withdraw-empty-pool');
    const tooMany = simulateLiquidityPoolWithdraw(
      withdrawOp({ amount: 101n }),
      pool({ reserveA: 100n, reserveB: 200n, totalPoolShares: 100n }),
    );
    expect(tooMany.resultCode).toBe(LIQUIDITY_POOL_WITHDRAW_UNDERFUNDED);
    expect(codes(tooMany)).toContain(
      'high:LIQUIDITY_POOL_WITHDRAW_UNDERFUNDED:withdraw-exceeds-shares',
    );
  });

  it('handles zero payouts with null tolerance', () => {
    const report = simulateLiquidityPoolWithdraw(
      withdrawOp({ amount: 1n, minAmountA: 0n, minAmountB: 0n }),
      pool({ reserveA: 1n, reserveB: 1n, totalPoolShares: 100n }),
    );
    expect(report.amountA).toBe('0');
    expect(report.amountB).toBe('0');
    expect(report.toleranceBpsA).toBeNull();
    expect(report.toleranceBpsB).toBeNull();
    expect(report.ok).toBe(false);
  });

  it('rejects invalid pool state on withdrawal', () => {
    const report = simulateLiquidityPoolWithdraw(
      withdrawOp(),
      pool({ reserveA: 100n, reserveB: 0n, totalPoolShares: 100n }),
    );
    expect(codes(report)).toContain('high:INVALID_POOL_STATE:invalid-pool-state');
  });
});

describe('pool snapshots and Horizon fetching', () => {
  it('parses Horizon liquidity pool snapshots', () => {
    const state = parsePoolSnapshot(
      {
        id: POOL_ID,
        type: 'constant_product',
        total_shares: '141.4213562',
        reserves: [
          { asset: 'native', amount: '100.0000000' },
          {
            asset: 'USDC:GB3KJPLFUYN5VL6R3GU3EGCGVCKFDSD7BEDX42HWG5BWFKB3KQGJJRMA',
            amount: '200.5000000',
          },
        ],
      },
      POOL_ID,
    );
    expect(state).toEqual({
      liquidityPoolId: POOL_ID,
      assetA: 'native',
      assetB: 'USDC:GB3KJPLFUYN5VL6R3GU3EGCGVCKFDSD7BEDX42HWG5BWFKB3KQGJJRMA',
      reserveA: 1_000_000_000n,
      reserveB: 2_005_000_000n,
      totalPoolShares: 1_414_213_562n,
    });
  });

  it('parses explicit pool snapshots with snake and camel case fields', () => {
    const snake = parsePoolSnapshot({
      liquidity_pool_id: POOL_ID,
      asset_a: 'native',
      asset_b: 'USDC:GABC',
      reserve_a: '100',
      reserve_b: '200',
      total_shares: '300',
    });
    expect(snake).toEqual({
      liquidityPoolId: POOL_ID,
      assetA: 'native',
      assetB: 'USDC:GABC',
      reserveA: 100n,
      reserveB: 200n,
      totalPoolShares: 300n,
    });
    const camel = parsePoolSnapshot(
      {
        reserveA: 1n,
        reserveB: '2.0000000',
        totalPoolShares: 3,
      },
      POOL_ID,
    );
    expect(camel).toEqual({
      liquidityPoolId: POOL_ID,
      reserveA: 1n,
      reserveB: 20_000_000n,
      totalPoolShares: 3n,
    });
  });

  it('parses snapshot amounts of supported types and alternate reserve fields', () => {
    const bigintAmounts = parsePoolSnapshot({
      id: POOL_ID,
      reserve: [{ amount: 5n }, { amount: 7n }],
      total_shares: 10n,
    });
    expect(bigintAmounts.reserveA).toBe(5n);
    expect(bigintAmounts.reserveB).toBe(7n);
    expect(bigintAmounts.totalPoolShares).toBe(10n);
    const numberAmounts = parsePoolSnapshot(
      {
        id: POOL_ID,
        reserves: [{ amount: 5 }, { amount: 7 }],
        total_shares: 10,
      },
      POOL_ID,
    );
    expect(numberAmounts.reserveA).toBe(5n);
    expect(numberAmounts.reserveB).toBe(7n);
    expect(numberAmounts.totalPoolShares).toBe(10n);
    expect(() =>
      parsePoolSnapshot({
        id: POOL_ID,
        reserves: [{ amount: true }, { amount: '1' }],
        total_shares: '1',
      }),
    ).toThrow(/Invalid reserve A/);
    expect(() =>
      parsePoolSnapshot({
        id: POOL_ID,
        reserves: [{ amount: '1' }, { amount: '1' }],
        total_shares: true,
      }),
    ).toThrow(/Invalid total_shares/);
    const numericAssets = parsePoolSnapshot({
      id: POOL_ID,
      asset_a: 123n,
      asset_b: 456,
      reserveA: 1n,
      reserveB: 2n,
      totalPoolShares: 3n,
    });
    expect(numericAssets.assetA).toBe('123');
    expect(numericAssets.assetB).toBe('456');
    const fractionalAsset = parsePoolSnapshot({
      id: POOL_ID,
      asset_a: 1.5,
      reserveA: 1n,
      reserveB: 2n,
      totalPoolShares: 3n,
    });
    expect(fractionalAsset.assetA).toBeUndefined();
  });

  it('rejects invalid snapshots', () => {
    expect(() => parsePoolSnapshot(null)).toThrow(/JSON object/);
    expect(() => parsePoolSnapshot({ reserveA: 1n, reserveB: 1n, totalPoolShares: 1n })).toThrow(
      /missing a liquidity pool id/,
    );
    expect(() =>
      parsePoolSnapshot(
        {
          id: OTHER_POOL_ID,
          reserveA: 1n,
          reserveB: 1n,
          totalPoolShares: 1n,
        },
        POOL_ID,
      ),
    ).toThrow(/is for/);
    expect(() => parsePoolSnapshot({ id: POOL_ID, reserves: [] })).toThrow(/exactly 2/);
    expect(() => parsePoolSnapshot({ id: POOL_ID, reserves: [null, {}] })).toThrow(
      /Invalid reserve/,
    );
    expect(() =>
      parsePoolSnapshot({
        id: POOL_ID,
        reserves: [{ amount: '1' }, { amount: '2' }],
      }),
    ).toThrow(/missing total_shares/);
    expect(() => parsePoolSnapshot({ id: POOL_ID })).toThrow(/must provide/);
    expect(() =>
      parsePoolSnapshot({
        id: POOL_ID,
        reserves: [{ amount: 'abc' }, { amount: '2' }],
        total_shares: '2',
      }),
    ).toThrow(/Invalid reserve A/);
  });

  it('fetches a liquidity pool from Horizon with an injectable fetch', async () => {
    const body = {
      id: POOL_ID,
      total_shares: '10.0000000',
      reserves: [
        { asset: 'native', amount: '30.0000000' },
        { asset: 'USDC:GABC', amount: '50.0000000' },
      ],
    };
    const mockFetch = vi.fn(async () => ({
      status: 200,
      ok: true,
      json: async () => body,
    })) as unknown as typeof fetch;
    const state = await fetchLiquidityPoolState(POOL_ID, {
      horizonUrl: 'https://horizon.example/',
      fetch: mockFetch,
      timeoutMs: 100,
    });
    expect(state.reserveA).toBe(300_000_000n);
    expect(state.reserveB).toBe(500_000_000n);
    expect(state.totalPoolShares).toBe(100_000_000n);
    const [url, init] = (mockFetch as unknown as { mock: { calls: [URL, RequestInit][] } }).mock
      .calls[0] as [URL, RequestInit];
    expect(url.toString()).toBe(`https://horizon.example/liquidity_pools/${POOL_ID}`);
    expect(init.headers).toEqual({ Accept: 'application/json' });

    const baseFetch = vi.fn(async () => ({
      status: 200,
      ok: true,
      json: async () => body,
    })) as unknown as typeof fetch;
    expect((await fetchLiquidityPoolState(POOL_ID, { fetch: baseFetch })).liquidityPoolId).toBe(
      POOL_ID,
    );

    const notFound = vi.fn(async () => ({ status: 404, ok: false })) as unknown as typeof fetch;
    await expect(fetchLiquidityPoolState(POOL_ID, { fetch: notFound })).rejects.toThrow(
      /not found/,
    );
    const failure = vi.fn(async () => ({ status: 500, ok: false })) as unknown as typeof fetch;
    await expect(fetchLiquidityPoolState(POOL_ID, { fetch: failure })).rejects.toThrow(/HTTP 500/);
    await expect(fetchLiquidityPoolState('bad', { fetch: baseFetch })).rejects.toThrow(/valid/);
    await expect(
      fetchLiquidityPoolState(POOL_ID, { horizonUrl: 'ftp://wrong', fetch: baseFetch }),
    ).rejects.toThrow(/http/);
    expect(DEFAULT_HORIZON).toBe('https://horizon.stellar.org');
  });

  it('falls back to the global fetch implementation', async () => {
    const body = {
      id: POOL_ID,
      total_shares: '10.0000000',
      reserves: [
        { asset: 'native', amount: '30.0000000' },
        { asset: 'USDC:GABC', amount: '50.0000000' },
      ],
    };
    const mockFetch = vi.fn(async () => ({
      status: 200,
      ok: true,
      json: async () => body,
    })) as unknown as typeof fetch;
    vi.stubGlobal('fetch', mockFetch);
    try {
      const state = await fetchLiquidityPoolState(POOL_ID, {
        horizonUrl: 'https://horizon.example',
      });
      expect(state.reserveA).toBe(300_000_000n);
      expect(mockFetch).toHaveBeenCalledTimes(1);
    } finally {
      vi.unstubAllGlobals();
    }
  });
});

describe('AmmDepositWithdrawSimulator API and rendering', () => {
  it('simulates deposit and withdraw envelopes through the class and standalone helpers', () => {
    const simulator = new AmmDepositWithdrawSimulator();
    expect(AmmDepositWithdrawSimulatorDefault).toBe(AmmDepositWithdrawSimulator);
    const depositReport = simulator.simulate({
      envelopeXdr: depositEnvelope(),
      pool: {
        liquidityPoolId: POOL_ID,
        reserveA: 1_000_000_000n,
        reserveB: 2_000_000_000n,
        totalPoolShares: 1_000_000_000n,
      },
      poolId: POOL_ID,
    });
    expect(depositReport.kind).toBe('liquidityPoolDeposit');
    expect(depositReport.amountA).toBe('100000000');
    expect(depositReport.amountB).toBe('200000000');
    const withdrawReport = simulator.simulate({
      envelopeXdr: withdrawEnvelope(),
      pool: {
        liquidityPoolId: POOL_ID,
        reserveA: 1_000_000_000n,
        reserveB: 2_000_000_000n,
        totalPoolShares: 1_000_000_000n,
      },
    });
    expect(withdrawReport.kind).toBe('liquidityPoolWithdraw');
    expect(withdrawReport.amountA).toBe('50000000');
    expect(withdrawReport.amountB).toBe('100000000');

    expect(simulator.simulateDeposit(depositEnvelope(), pool()).kind).toBe('liquidityPoolDeposit');
    expect(simulator.simulateWithdraw(withdrawEnvelope(), pool()).kind).toBe(
      'liquidityPoolWithdraw',
    );
    expect(simulator.decode(depositEnvelope())).toHaveLength(1);
    expect(
      simulateLiquidityPoolOp({ ...withdrawOp(), liquidityPoolId: POOL_ID }, pool()).kind,
    ).toBe('liquidityPoolWithdraw');
  });

  it('selects operations by pool id and index and reports selection errors', () => {
    const simulator = new AmmDepositWithdrawSimulator();
    const envelope = depositEnvelope({ poolId: POOL_ID, second: 'withdraw' });
    const second = simulator.simulate({
      envelopeXdr: envelope,
      pool: pool(),
      operationIndex: 1,
    });
    expect(second.operationIndex).toBe(1);
    expect(second.kind).toBe('liquidityPoolWithdraw');
    const all = simulator.simulateAll({ envelopeXdr: envelope, pool: pool() });
    expect(all).toHaveLength(2);
    const matching = simulator.simulateAll({
      envelopeXdr: envelope,
      pool: pool(),
      poolId: POOL_ID,
      operationIndex: 0,
    });
    expect(matching).toHaveLength(1);
    expect(() =>
      simulator.simulate({
        envelopeXdr: depositEnvelope({ poolId: OTHER_POOL_ID }),
        pool: pool(),
        poolId: POOL_ID,
      }),
    ).toThrow(/no liquidity pool operation/);
    expect(() =>
      simulator.simulate({ envelopeXdr: envelope, pool: pool(), operationIndex: 99 }),
    ).toThrow(/index 99/);
    expect(() =>
      simulator.simulate({
        envelopeXdr: new TransactionBuilder(new Account(SOURCE, '1'), {
          fee: '100',
          networkPassphrase: PASS,
        })
          .addOperation(Operation.bumpSequence({ bumpTo: '2' }))
          .setTimeout(0)
          .build()
          .toXDR(),
        pool: pool(),
      }),
    ).toThrow(/no LiquidityPoolDeposit/);
    expect(() =>
      simulator.simulateAll({
        envelopeXdr: depositEnvelope({ poolId: OTHER_POOL_ID }),
        pool: pool(),
        poolId: POOL_ID,
      }),
    ).toThrow(/no matching/);
    expect(() => simulator.simulateWithdraw(depositEnvelope(), pool())).toThrow(
      /no LiquidityPoolDeposit/,
    );
    expect(() => simulator.simulateDeposit(withdrawEnvelope(), pool())).toThrow(
      /no LiquidityPoolDeposit/,
    );
  });

  it('runs against mocked snapshots and live-fetched pools', async () => {
    const snapshot = {
      id: POOL_ID,
      total_shares: '100.0000000',
      reserves: [
        { asset: 'native', amount: '100.0000000' },
        { asset: 'USDC:GABC', amount: '200.0000000' },
      ],
    };
    const simulator = new AmmDepositWithdrawSimulator();
    const fromSnapshot = await simulator.run({
      envelopeXdr: depositEnvelope(),
      poolId: POOL_ID,
      poolSnapshot: snapshot,
    });
    expect(fromSnapshot.kind).toBe('liquidityPoolDeposit');
    expect(fromSnapshot.wouldSucceed).toBe(true);
    const fromPool = await simulator.run({
      envelopeXdr: withdrawEnvelope(),
      pool: {
        liquidityPoolId: POOL_ID,
        reserveA: 100_000_000n,
        reserveB: 200_000_000n,
        totalPoolShares: 100_000_000n,
      },
    });
    expect(fromPool.kind).toBe('liquidityPoolWithdraw');
    const fromSnapshotWithSelection = await simulator.run({
      envelopeXdr: depositEnvelope({ second: 'withdraw' }),
      poolId: POOL_ID,
      operationIndex: 1,
      poolSnapshot: snapshot,
    });
    expect(fromSnapshotWithSelection.kind).toBe('liquidityPoolWithdraw');

    const mockFetch = vi.fn(async () => ({
      status: 200,
      ok: true,
      json: async () => snapshot,
    })) as unknown as typeof fetch;
    const liveSimulator = new AmmDepositWithdrawSimulator({
      horizonUrl: 'https://horizon.test',
      fetch: mockFetch,
    });
    const live = await liveSimulator.run({ envelopeXdr: depositEnvelope() });
    expect(live.kind).toBe('liquidityPoolDeposit');
    const allLive = await liveSimulator.runAll({
      envelopeXdr: depositEnvelope({ second: 'withdraw' }),
      poolId: POOL_ID,
    });
    expect(allLive).toHaveLength(2);
    expect(liveSimulator.fetchPool).toBeTypeOf('function');
    expect(await liveSimulator.fetchPool(POOL_ID)).toMatchObject({ liquidityPoolId: POOL_ID });
    const allPool = await simulator.runAll({
      envelopeXdr: withdrawEnvelope({ secondDeposit: true }),
      pool: {
        liquidityPoolId: POOL_ID,
        reserveA: 100_000_000n,
        reserveB: 200_000_000n,
        totalPoolShares: 100_000_000n,
      },
    });
    expect(allPool).toHaveLength(2);
    const allSnapshot = await simulator.runAll({
      envelopeXdr: depositEnvelope({ second: 'withdraw' }),
      poolSnapshot: snapshot,
    });
    expect(allSnapshot).toHaveLength(2);
    const emptyEnvelope = new TransactionBuilder(new Account(SOURCE, '1'), {
      fee: '100',
      networkPassphrase: PASS,
    })
      .addOperation(Operation.bumpSequence({ bumpTo: '3' }))
      .setTimeout(0)
      .build()
      .toXDR();
    await expect(simulator.run({ envelopeXdr: emptyEnvelope })).rejects.toThrow(
      /no LiquidityPoolDeposit/,
    );
    await expect(simulator.runAll({ envelopeXdr: emptyEnvelope })).rejects.toThrow(
      /no LiquidityPoolDeposit/,
    );
  });

  it('routes run and runAll with an explicit pool and selections', async () => {
    const simulator = new AmmDepositWithdrawSimulator();
    const state = pool();
    const single = await simulator.run({
      envelopeXdr: depositEnvelope({ second: 'withdraw' }),
      pool: state,
      poolId: POOL_ID,
      operationIndex: 1,
    });
    expect(single.kind).toBe('liquidityPoolWithdraw');
    expect(single.operationIndex).toBe(1);
    const snapshot = {
      id: POOL_ID,
      total_shares: '100.0000000',
      reserves: [
        { asset: 'native', amount: '100.0000000' },
        { asset: 'USDC:GABC', amount: '200.0000000' },
      ],
    };
    const snap = await simulator.run({
      envelopeXdr: depositEnvelope(),
      poolSnapshot: snapshot,
    });
    expect(snap.kind).toBe('liquidityPoolDeposit');
    const all = await simulator.runAll({
      envelopeXdr: depositEnvelope({ second: 'withdraw' }),
      pool: state,
      poolId: POOL_ID,
      operationIndex: 0,
    });
    expect(all).toHaveLength(1);
    expect(all[0]?.kind).toBe('liquidityPoolDeposit');
    const snapAll = await simulator.runAll({
      envelopeXdr: depositEnvelope({ second: 'withdraw' }),
      poolId: POOL_ID,
      operationIndex: 1,
      poolSnapshot: snapshot,
    });
    expect(snapAll).toHaveLength(1);
    expect(snapAll[0]?.kind).toBe('liquidityPoolWithdraw');
  });

  it('renders text reports for all verdicts and value shapes', () => {
    const okDeposit = simulateLiquidityPoolDeposit(
      depositOp({
        maxAmountA: 1_000n,
        maxAmountB: 2_000n,
        minPrice: { n: 1n, d: 4n },
        maxPrice: { n: 3n, d: 4n },
      }),
      pool({ reserveA: 1_000n, reserveB: 2_000n, totalPoolShares: 500n }),
    );
    const okText = renderAmmReport(okDeposit);
    expect(okText).toContain('LiquidityPoolDeposit simulation');
    expect(okText).toContain('spot price: 1/2');
    expect(okText).toContain('tolerance:');
    expect(okText).toContain('Result: OK.');

    const initial = simulateLiquidityPoolDeposit(
      depositOp({
        maxAmountA: 1_000_000_000n,
        maxAmountB: 2_000_000_000n,
        minPrice: { n: 1n, d: 3n },
        maxPrice: { n: 2n, d: 3n },
      }),
      { liquidityPoolId: POOL_ID, reserveA: 0n, reserveB: 0n, totalPoolShares: 0n },
    );
    const initialText = renderAmmReport(initial);
    expect(initialText).toContain('deposit price: 1/2');
    expect(initialText).not.toContain('spot price:');
    expect(initialText).toContain('price in bounds: yes');

    const risky = simulateLiquidityPoolDeposit(
      depositOp({
        minPrice: { n: 1n, d: 1_000_000n },
        maxPrice: { n: 1_000_000n, d: 1n },
      }),
      pool(),
    );
    expect(renderAmmReport(risky)).toContain('Result: RISKY.');

    const failed = simulateLiquidityPoolDeposit(
      depositOp({
        maxAmountA: 100n,
        maxAmountB: 100n,
        minPrice: { n: 2n, d: 1n },
        maxPrice: { n: 3n, d: 1n },
      }),
      pool({ reserveA: 100n, reserveB: 100n, totalPoolShares: 100n }),
    );
    expect(renderAmmReport(failed)).toContain('Result: FAIL.');

    const okWithdraw = simulateLiquidityPoolWithdraw(
      withdrawOp({ amount: 25n, minAmountA: 20n, minAmountB: 40n }),
      pool({ reserveA: 100n, reserveB: 200n, totalPoolShares: 100n }),
    );
    const withdrawText = renderAmmReport(okWithdraw);
    expect(withdrawText).toContain('LiquidityPoolWithdraw simulation');
    expect(withdrawText).toContain('shares burned:');
    expect(withdrawText).toContain('tolerance: A 2000 bps, B 2000 bps');
    expect(withdrawText).toContain('Result: OK.');

    const zeroPayout = simulateLiquidityPoolWithdraw(
      withdrawOp({ amount: 1n, minAmountA: 1n, minAmountB: 1n }),
      pool({ reserveA: 1n, reserveB: 1n, totalPoolShares: 100n }),
    );
    const zeroText = renderAmmReport(zeroPayout);
    expect(zeroText).toContain('tolerance: A n/a bps, B n/a bps');
    expect(zeroText).toContain('Result: FAIL.');

    const riskyWithdraw = simulateLiquidityPoolWithdraw(
      withdrawOp({ amount: 25n, minAmountA: 0n, minAmountB: 0n }),
      pool({ reserveA: 100n, reserveB: 200n, totalPoolShares: 100n }),
    );
    expect(renderAmmReport(riskyWithdraw)).toContain('Result: RISKY.');

    const noFindingsFailed = {
      ...failed,
      findings: [],
      ok: false,
      wouldSucceed: false,
      resultCode: LIQUIDITY_POOL_DEPOSIT_MALFORMED,
    } as AmmDepositReport;
    expect(renderAmmReport(noFindingsFailed)).not.toContain('Findings:');

    const noSource = simulateLiquidityPoolWithdraw(
      withdrawOp({ source: null, amount: 25n, minAmountA: 20n, minAmountB: 40n }),
      pool({ reserveA: 100n, reserveB: 200n, totalPoolShares: 100n }),
    );
    expect(renderAmmReport(noSource)).toContain('source: unknown');

    const missingDeposit = simulateLiquidityPoolDeposit(
      depositOp({
        maxAmountA: 0n,
        maxAmountB: 1n,
        minPrice: { n: 0n, d: 1n },
      }),
      { liquidityPoolId: POOL_ID, reserveA: 0n, reserveB: 0n, totalPoolShares: 0n },
    );
    const missingText = renderAmmReport(missingDeposit);
    expect(missingText).not.toContain('deposit price:');
    expect(missingText).not.toContain('tolerance:');
  });
});

let dir: string;

async function cli(args: string[]): Promise<{ code: number; stdout: string; stderr: string }> {
  try {
    const { stdout, stderr } = await run('node', [CLI, ...args], {
      env: { ...process.env, NO_COLOR: '1' },
      cwd: dir,
      maxBuffer: 8 * 1024 * 1024,
    });
    return { code: 0, stdout, stderr };
  } catch (error) {
    const e = error as { code?: number; stdout?: string; stderr?: string };
    return { code: e.code ?? 1, stdout: e.stdout ?? '', stderr: e.stderr ?? '' };
  }
}

describe('simulate-lp-op CLI', () => {
  beforeAll(async () => {
    dir = await mkdtemp(join(tmpdir(), 'amm-cli-'));
    await writeFile(
      join(dir, 'pool.json'),
      JSON.stringify({
        id: POOL_ID,
        total_shares: '100.0000000',
        reserves: [
          { asset: 'native', amount: '100.0000000' },
          { asset: 'USDC:GABC', amount: '200.0000000' },
        ],
      }),
    );
    await writeFile(
      join(dir, 'bad-pool.json'),
      JSON.stringify({ id: OTHER_POOL_ID, reserveA: '1', reserveB: '1', totalPoolShares: '1' }),
    );
    await writeFile(join(dir, 'broken.json'), '{ broken');
    await writeFile(join(dir, 'deposit.xdr'), depositEnvelope());
    await writeFile(join(dir, 'withdraw.xdr'), withdrawEnvelope());
    await writeFile(
      join(dir, 'risky.xdr'),
      depositEnvelope({ minPrice: { n: 1, d: 1_000_000 }, maxPrice: { n: 1_000_000, d: 1 } }),
    );
  });

  afterAll(async () => {
    await rm(dir, { recursive: true, force: true });
  });

  it('simulates a deposit from a snapshot and prints JSON', async () => {
    const text = await cli([
      'simulate-lp-op',
      '--xdr',
      depositEnvelope(),
      '--pool-id',
      POOL_ID,
      '--pool-snapshot',
      'pool.json',
    ]);
    expect(text.code).toBe(0);
    expect(text.stdout).toContain('Result: OK.');
    expect(text.stdout).toContain('LIQUIDITY_POOL_DEPOSIT_SUCCESS');

    const json = await cli([
      'simulate-lp-op',
      '--xdr-file',
      'deposit.xdr',
      '--pool-id',
      POOL_ID,
      '--pool-snapshot',
      'pool.json',
      '--format',
      'json',
    ]);
    expect(json.code).toBe(0);
    const report = JSON.parse(json.stdout) as AmmDepositReport;
    expect(report.kind).toBe('liquidityPoolDeposit');
    expect(report.amountA).toBe('100000000');
    expect(report.amountB).toBe('200000000');
    expect(report.sharesMinted).toBe('100000000');
    expect(report.resultCode).toBe(LIQUIDITY_POOL_DEPOSIT_SUCCESS);
  });

  it('accepts direct reserve flags and --json', async () => {
    const result = await cli([
      'simulate-lp-op',
      '--xdr',
      withdrawEnvelope(),
      '--pool-id',
      POOL_ID,
      '--reserve-a',
      '100.0000000',
      '--reserve-b',
      '200.0000000',
      '--total-shares',
      '100.0000000',
      '--json',
    ]);
    expect(result.code).toBe(0);
    const report = JSON.parse(result.stdout) as AmmWithdrawReport;
    expect(report.kind).toBe('liquidityPoolWithdraw');
    expect(report.amountA).toBe('50000000');
    expect(report.amountB).toBe('100000000');
  });

  it('exits 1 for sandwich risk and failed operations', async () => {
    const risky = await cli([
      'simulate-lp-op',
      '--xdr-file',
      'risky.xdr',
      '--pool-id',
      POOL_ID,
      '--reserve-a',
      '100.0000000',
      '--reserve-b',
      '200.0000000',
      '--total-shares',
      '100.0000000',
    ]);
    expect(risky.code).toBe(1);
    expect(risky.stdout).toContain('Result: RISKY.');
    expect(risky.stdout).toContain('sandwich');

    const failed = await cli([
      'simulate-lp-op',
      '--xdr',
      withdrawEnvelope({ minAmountA: '10', minAmountB: '20' }),
      '--pool-id',
      POOL_ID,
      '--pool-snapshot',
      'pool.json',
    ]);
    expect(failed.code).toBe(1);
    expect(failed.stdout).toContain('Result: FAIL.');
    expect(failed.stdout).toContain('LIQUIDITY_POOL_WITHDRAW_UNDER_MINIMUM');
  });

  it('exits 2 for usage errors and bad inputs', async () => {
    expect((await cli(['simulate-lp-op'])).code).toBe(2);
    expect(
      (await cli(['simulate-lp-op', '--xdr', depositEnvelope(), '--pool-id', 'bad'])).code,
    ).toBe(2);
    expect(
      (await cli(['simulate-lp-op', '--xdr', depositEnvelope(), '--pool-id', POOL_ID, '--nope']))
        .stderr,
    ).toContain('Unknown option --nope');
    expect(
      (
        await cli([
          'simulate-lp-op',
          '--xdr',
          depositEnvelope(),
          '--pool-id',
          POOL_ID,
          '--format',
          'xml',
        ])
      ).stderr,
    ).toContain('Unknown format xml');
    expect(
      (
        await cli([
          'simulate-lp-op',
          '--xdr',
          depositEnvelope(),
          '--pool-id',
          POOL_ID,
          '--reserve-a',
          '1',
        ])
      ).stderr,
    ).toContain('must be supplied together');
    expect(
      (
        await cli([
          'simulate-lp-op',
          '--xdr',
          'not-xdr',
          '--pool-id',
          POOL_ID,
          '--pool-snapshot',
          'pool.json',
        ])
      ).code,
    ).toBe(2);
    expect(
      (
        await cli([
          'simulate-lp-op',
          '--xdr',
          depositEnvelope(),
          '--pool-id',
          POOL_ID,
          '--pool-snapshot',
          'bad-pool.json',
        ])
      ).stderr,
    ).toContain('is for');
    expect(
      (
        await cli([
          'simulate-lp-op',
          '--xdr',
          depositEnvelope(),
          '--pool-id',
          POOL_ID,
          '--pool-snapshot',
          'broken.json',
        ])
      ).code,
    ).toBe(2);
    expect(
      (
        await cli([
          'simulate-lp-op',
          '--xdr',
          depositEnvelope({ poolId: OTHER_POOL_ID }),
          '--pool-id',
          POOL_ID,
          '--pool-snapshot',
          'pool.json',
        ])
      ).stderr,
    ).toContain('no liquidity pool operation');
    expect(
      (
        await cli([
          'simulate-lp-op',
          '--xdr-file',
          'missing.xdr',
          '--pool-id',
          POOL_ID,
          '--pool-snapshot',
          'pool.json',
        ])
      ).code,
    ).toBe(2);
  });

  it('is described in --help', async () => {
    const { stdout } = await cli(['--help']);
    expect(stdout).toContain('simulate-lp-op');
  });
});

import { StrKey, xdr } from '@stellar/stellar-base';

export const INT64_MAX = 9223372036854775807n;
export const STROOPS_PER_UNIT = 10_000_000n;
export const BPS_SCALE = 10_000n;
export const UNCONSTRAINED_PRICE_BOUND = 1_000_000n;
export const DEFAULT_HORIZON = 'https://horizon.stellar.org';

export type AmmAmount = bigint | string | number;
export type AmmSeverity = 'high' | 'medium' | 'low' | 'info';
export type AmmOperationType = 'liquidityPoolDeposit' | 'liquidityPoolWithdraw';

export const LIQUIDITY_POOL_DEPOSIT_SUCCESS = 'LIQUIDITY_POOL_DEPOSIT_SUCCESS';
export const LIQUIDITY_POOL_DEPOSIT_MALFORMED = 'LIQUIDITY_POOL_DEPOSIT_MALFORMED';
export const LIQUIDITY_POOL_DEPOSIT_BAD_PRICE = 'LIQUIDITY_POOL_DEPOSIT_BAD_PRICE';
export const LIQUIDITY_POOL_DEPOSIT_POOL_FULL = 'LIQUIDITY_POOL_DEPOSIT_POOL_FULL';
export const LIQUIDITY_POOL_WITHDRAW_SUCCESS = 'LIQUIDITY_POOL_WITHDRAW_SUCCESS';
export const LIQUIDITY_POOL_WITHDRAW_MALFORMED = 'LIQUIDITY_POOL_WITHDRAW_MALFORMED';
export const LIQUIDITY_POOL_WITHDRAW_UNDER_MINIMUM = 'LIQUIDITY_POOL_WITHDRAW_UNDER_MINIMUM';
export const LIQUIDITY_POOL_WITHDRAW_UNDERFUNDED = 'LIQUIDITY_POOL_WITHDRAW_UNDERFUNDED';

export interface PriceRatio {
  n: bigint;
  d: bigint;
}

export interface AmmPriceReport {
  n: string;
  d: string;
}

export interface AmmToleranceReport {
  lower: string;
  upper: string;
  band: string;
}

export interface PriceToleranceBps {
  lower: bigint;
  upper: bigint;
  band: bigint;
}

export interface AmmFinding {
  id: string;
  severity: AmmSeverity;
  code: string;
  message: string;
}

export interface AmmPoolStateInput {
  liquidityPoolId?: string;
  assetA?: string;
  assetB?: string;
  reserveA: AmmAmount;
  reserveB: AmmAmount;
  totalPoolShares: AmmAmount;
}

export interface LiquidityPoolState {
  liquidityPoolId: string;
  assetA?: string;
  assetB?: string;
  reserveA: bigint;
  reserveB: bigint;
  totalPoolShares: bigint;
}

export interface AmmPoolReport {
  liquidityPoolId: string;
  assetA?: string;
  assetB?: string;
  reserveA: string;
  reserveB: string;
  totalPoolShares: string;
}

export interface DecodedLiquidityPoolDepositOp {
  type: 'liquidityPoolDeposit';
  operationIndex: number;
  source: string | null;
  liquidityPoolId: string;
  maxAmountA: bigint;
  maxAmountB: bigint;
  minPrice: PriceRatio;
  maxPrice: PriceRatio;
}

export interface DecodedLiquidityPoolWithdrawOp {
  type: 'liquidityPoolWithdraw';
  operationIndex: number;
  source: string | null;
  liquidityPoolId: string;
  amount: bigint;
  minAmountA: bigint;
  minAmountB: bigint;
}

export type DecodedLiquidityPoolOp = DecodedLiquidityPoolDepositOp | DecodedLiquidityPoolWithdrawOp;

export interface AmmDepositReport {
  kind: 'liquidityPoolDeposit';
  operationIndex: number;
  source: string | null;
  liquidityPoolId: string;
  pool: AmmPoolReport;
  maxAmountA: string;
  maxAmountB: string;
  minPrice: AmmPriceReport;
  maxPrice: AmmPriceReport;
  amountA: string;
  amountB: string;
  sharesMinted: string;
  depositPrice: AmmPriceReport | null;
  spotPrice: AmmPriceReport | null;
  minPriceSatisfied: boolean;
  maxPriceSatisfied: boolean;
  priceInBounds: boolean;
  spotPriceInBounds: boolean | null;
  toleranceBps: AmmToleranceReport | null;
  resultingPool: AmmPoolReport;
  resultCode: string;
  wouldSucceed: boolean;
  sandwichRisk: boolean;
  ok: boolean;
  findings: AmmFinding[];
}

export interface AmmWithdrawReport {
  kind: 'liquidityPoolWithdraw';
  operationIndex: number;
  source: string | null;
  liquidityPoolId: string;
  pool: AmmPoolReport;
  sharesBurned: string;
  minAmountA: string;
  minAmountB: string;
  amountA: string;
  amountB: string;
  minAmountASatisfied: boolean;
  minAmountBSatisfied: boolean;
  toleranceBpsA: string | null;
  toleranceBpsB: string | null;
  resultingPool: AmmPoolReport;
  resultCode: string;
  wouldSucceed: boolean;
  sandwichRisk: boolean;
  ok: boolean;
  findings: AmmFinding[];
}

export type AmmSimulationReport = AmmDepositReport | AmmWithdrawReport;

export interface DepositMathResult {
  amountA: bigint;
  amountB: bigint;
  shares: bigint;
}

export interface WithdrawalMathResult {
  amountA: bigint;
  amountB: bigint;
}

export interface AmmFetchOptions {
  horizonUrl?: string;
  fetch?: typeof fetch;
  timeoutMs?: number;
}

export interface AmmSimulationInput {
  envelopeXdr: string;
  pool: AmmPoolStateInput;
  operationIndex?: number;
  poolId?: string;
}

export interface AmmRunInput {
  envelopeXdr: string;
  poolId?: string;
  operationIndex?: number;
  pool?: AmmPoolStateInput;
  poolSnapshot?: unknown;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function stringField(record: Record<string, unknown>, names: string[]): string | undefined {
  for (const name of names) {
    const value = record[name];
    if (typeof value === 'string') return value;
    if (typeof value === 'bigint') return value.toString();
    if (typeof value === 'number' && Number.isSafeInteger(value)) return String(value);
  }
  return undefined;
}

function amountField(record: Record<string, unknown>, names: string[]): unknown {
  for (const name of names) {
    if (record[name] !== undefined) return record[name];
  }
  return undefined;
}

export function parseAmount(value: AmmAmount, label = 'amount'): bigint {
  if (typeof value === 'bigint') return value;
  if (typeof value === 'number') {
    if (!Number.isSafeInteger(value)) {
      throw new Error(`Invalid ${label} "${value}": expected an integer`);
    }
    return BigInt(value);
  }
  if (typeof value !== 'string') {
    throw new Error(`Invalid ${label}: expected an integer, decimal string or bigint`);
  }
  const trimmed = value.trim();
  if (/^-?\d+$/.test(trimmed)) return BigInt(trimmed);
  if (/^-?\d+\.\d{1,7}$/.test(trimmed)) {
    const negative = trimmed.startsWith('-');
    const magnitude = negative ? trimmed.slice(1) : trimmed;
    const [whole, fraction = ''] = magnitude.split('.');
    const stroops = BigInt(whole as string) * STROOPS_PER_UNIT + BigInt(fraction.padEnd(7, '0'));
    return negative ? -stroops : stroops;
  }
  throw new Error(`Invalid ${label} "${value}"`);
}

function parseDecimalAmount(value: unknown, label: string): bigint {
  if (typeof value === 'bigint') return value;
  if (typeof value === 'number' && Number.isSafeInteger(value)) return BigInt(value);
  if (typeof value !== 'string') throw new Error(`Invalid ${label}`);
  const trimmed = value.trim();
  if (!/^\d+(?:\.\d{1,7})?$/.test(trimmed)) throw new Error(`Invalid ${label} "${value}"`);
  const [whole, fraction = ''] = trimmed.split('.');
  return BigInt(whole as string) * STROOPS_PER_UNIT + BigInt(fraction.padEnd(7, '0'));
}

export function stroopsToDecimal(value: bigint): string {
  const negative = value < 0n;
  const absolute = negative ? -value : value;
  const whole = absolute / STROOPS_PER_UNIT;
  const fraction = (absolute % STROOPS_PER_UNIT).toString().padStart(7, '0');
  return `${negative ? '-' : ''}${whole}.${fraction}`;
}

export function floorDiv(a: bigint, b: bigint): bigint {
  if (b === 0n) throw new RangeError('Division by zero');
  let numerator = a;
  let denominator = b;
  if (denominator < 0n) {
    numerator = -numerator;
    denominator = -denominator;
  }
  const quotient = numerator / denominator;
  if (numerator < 0n && numerator % denominator !== 0n) return quotient - 1n;
  return quotient;
}

export function ceilDiv(a: bigint, b: bigint): bigint {
  if (b === 0n) throw new RangeError('Division by zero');
  let numerator = a;
  let denominator = b;
  if (denominator < 0n) {
    numerator = -numerator;
    denominator = -denominator;
  }
  const quotient = numerator / denominator;
  if (numerator > 0n && numerator % denominator !== 0n) return quotient + 1n;
  return quotient;
}

export function isqrt(value: bigint): bigint {
  if (value < 0n) throw new RangeError('Cannot take the integer square root of a negative value');
  if (value < 2n) return value;
  const bitLength = value.toString(2).length;
  let current = 1n << BigInt((bitLength + 1) >> 1);
  let next = (current + value / current) >> 1n;
  while (next < current) {
    current = next;
    next = (current + value / current) >> 1n;
  }
  return current;
}

export function integerSqrt(value: bigint): bigint {
  return isqrt(value);
}

function gcd(a: bigint, b: bigint): bigint {
  let x = a < 0n ? -a : a;
  let y = b;
  while (y !== 0n) {
    const remainder = x % y;
    x = y;
    y = remainder;
  }
  return x;
}

export function reducePrice(price: PriceRatio): PriceRatio {
  let n = price.n;
  let d = price.d;
  if (d < 0n) {
    n = -n;
    d = -d;
  }
  if (n === 0n) return { n: 0n, d: 1n };
  const divisor = gcd(n, d);
  return { n: n / divisor, d: d / divisor };
}

export function comparePrice(a: PriceRatio, b: PriceRatio): number {
  const left = a.n * b.d;
  const right = b.n * a.d;
  return left < right ? -1 : left > right ? 1 : 0;
}

export function isUnconstrainedMinPrice(price: PriceRatio): boolean {
  if (price.n <= 0n || price.d <= 0n) return true;
  return price.n * UNCONSTRAINED_PRICE_BOUND <= price.d;
}

export function isUnconstrainedMaxPrice(price: PriceRatio): boolean {
  if (price.n <= 0n || price.d <= 0n) return true;
  return price.n >= UNCONSTRAINED_PRICE_BOUND * price.d;
}

export function computePriceToleranceBps(
  spot: PriceRatio,
  min: PriceRatio,
  max: PriceRatio,
): PriceToleranceBps {
  if (spot.n <= 0n || spot.d <= 0n) throw new RangeError('Spot price must be positive');
  if (min.n <= 0n || min.d <= 0n) throw new RangeError('Minimum price must be positive');
  if (max.n <= 0n || max.d <= 0n) throw new RangeError('Maximum price must be positive');
  const lowerNumerator = (spot.n * min.d - min.n * spot.d) * BPS_SCALE;
  const lowerDenominator = min.d * spot.n;
  const upperNumerator = (max.n * spot.d - spot.n * max.d) * BPS_SCALE;
  const upperDenominator = max.d * spot.n;
  const bandNumerator = (max.n * min.d - min.n * max.d) * spot.d * BPS_SCALE;
  const bandDenominator = max.d * min.d * spot.n;
  return {
    lower: floorDiv(lowerNumerator, lowerDenominator),
    upper: floorDiv(upperNumerator, upperDenominator),
    band: floorDiv(bandNumerator, bandDenominator),
  };
}

export function computeDepositAmounts(
  maxAmountA: bigint,
  maxAmountB: bigint,
  reserveA: bigint,
  reserveB: bigint,
  totalPoolShares: bigint,
): DepositMathResult {
  if (maxAmountA <= 0n || maxAmountB <= 0n) {
    throw new RangeError('Deposit maximums must be positive');
  }
  if (totalPoolShares === 0n) {
    return {
      amountA: maxAmountA,
      amountB: maxAmountB,
      shares: isqrt(maxAmountA * maxAmountB),
    };
  }
  if (reserveA <= 0n || reserveB <= 0n) {
    throw new RangeError('Non-empty pool reserves must be positive');
  }
  const sharesA = (totalPoolShares * maxAmountA) / reserveA;
  const sharesB = (totalPoolShares * maxAmountB) / reserveB;
  const shares = sharesA < sharesB ? sharesA : sharesB;
  return {
    amountA: ceilDiv(shares * reserveA, totalPoolShares),
    amountB: ceilDiv(shares * reserveB, totalPoolShares),
    shares,
  };
}

export function computeWithdrawalAmounts(
  shares: bigint,
  reserveA: bigint,
  reserveB: bigint,
  totalPoolShares: bigint,
): WithdrawalMathResult {
  if (shares <= 0n) throw new RangeError('Withdrawal share amount must be positive');
  if (reserveA < 0n || reserveB < 0n) throw new RangeError('Pool reserves must be non-negative');
  if (totalPoolShares <= 0n) throw new RangeError('Total pool shares must be positive');
  if (shares > totalPoolShares) throw new RangeError('Withdrawal exceeds total pool shares');
  return {
    amountA: (shares * reserveA) / totalPoolShares,
    amountB: (shares * reserveB) / totalPoolShares,
  };
}

function muxedAccountAddress(account: xdr.MuxedAccount): string {
  if (account.switch().name === 'keyTypeEd25519') {
    return StrKey.encodeEd25519PublicKey(account.ed25519());
  }
  const muxed = account.med25519();
  const id = muxed.id().toXDR('raw');
  return StrKey.encodeMed25519PublicKey(Buffer.concat([muxed.ed25519(), id]));
}

function envelopeContents(envelope: xdr.TransactionEnvelope): {
  source: string;
  operations: xdr.Operation[];
} {
  if (envelope.switch().name === 'envelopeTypeTxV0') {
    const transaction = envelope.v0().tx();
    return {
      source: StrKey.encodeEd25519PublicKey(transaction.sourceAccountEd25519()),
      operations: transaction.operations(),
    };
  }
  if (envelope.switch().name === 'envelopeTypeTx') {
    const transaction = envelope.v1().tx();
    return {
      source: muxedAccountAddress(transaction.sourceAccount()),
      operations: transaction.operations(),
    };
  }
  const transaction = envelope.feeBump().tx().innerTx().v1().tx();
  return {
    source: muxedAccountAddress(transaction.sourceAccount()),
    operations: transaction.operations(),
  };
}

function poolIdToString(id: unknown): string {
  return Buffer.from(id as Uint8Array).toString('hex');
}

export function decodeLiquidityPoolOps(envelopeXdr: string): DecodedLiquidityPoolOp[] {
  let envelope: xdr.TransactionEnvelope;
  try {
    envelope = xdr.TransactionEnvelope.fromXDR(envelopeXdr, 'base64');
  } catch (error) {
    throw new TypeError(`Cannot decode transaction envelope XDR: ${(error as Error).message}`, {
      cause: error,
    });
  }
  const { source: transactionSource, operations } = envelopeContents(envelope);
  const decoded: DecodedLiquidityPoolOp[] = [];
  for (const [index, operation] of operations.entries()) {
    const operationSource = operation.sourceAccount();
    const source =
      operationSource === null || operationSource === undefined
        ? transactionSource
        : muxedAccountAddress(operationSource);
    const body = operation.body();
    const switchName = body.switch().name;
    if (switchName === 'liquidityPoolDeposit') {
      const deposit = body.liquidityPoolDepositOp();
      decoded.push({
        type: 'liquidityPoolDeposit',
        operationIndex: index,
        source,
        liquidityPoolId: poolIdToString(deposit.liquidityPoolId()),
        maxAmountA: BigInt(deposit.maxAmountA().toString()),
        maxAmountB: BigInt(deposit.maxAmountB().toString()),
        minPrice: { n: BigInt(deposit.minPrice().n()), d: BigInt(deposit.minPrice().d()) },
        maxPrice: { n: BigInt(deposit.maxPrice().n()), d: BigInt(deposit.maxPrice().d()) },
      });
    } else if (switchName === 'liquidityPoolWithdraw') {
      const withdraw = body.liquidityPoolWithdrawOp();
      decoded.push({
        type: 'liquidityPoolWithdraw',
        operationIndex: index,
        source,
        liquidityPoolId: poolIdToString(withdraw.liquidityPoolId()),
        amount: BigInt(withdraw.amount().toString()),
        minAmountA: BigInt(withdraw.minAmountA().toString()),
        minAmountB: BigInt(withdraw.minAmountB().toString()),
      });
    }
  }
  return decoded;
}

export function normalizePoolState(input: AmmPoolStateInput): LiquidityPoolState {
  const state: LiquidityPoolState = {
    liquidityPoolId: input.liquidityPoolId ?? '',
    reserveA: parseAmount(input.reserveA, 'reserveA'),
    reserveB: parseAmount(input.reserveB, 'reserveB'),
    totalPoolShares: parseAmount(input.totalPoolShares, 'totalPoolShares'),
  };
  if (input.assetA !== undefined) state.assetA = input.assetA;
  if (input.assetB !== undefined) state.assetB = input.assetB;
  return state;
}

function resolvePool(poolId: string, input: AmmPoolStateInput): LiquidityPoolState {
  const pool = normalizePoolState(input);
  if (pool.liquidityPoolId !== '' && pool.liquidityPoolId.toLowerCase() !== poolId.toLowerCase()) {
    throw new Error(`Pool state is for ${pool.liquidityPoolId}, not ${poolId}`);
  }
  if (pool.liquidityPoolId === '') pool.liquidityPoolId = poolId;
  return pool;
}

function poolReport(pool: LiquidityPoolState): AmmPoolReport {
  return {
    liquidityPoolId: pool.liquidityPoolId,
    ...(pool.assetA !== undefined ? { assetA: pool.assetA } : {}),
    ...(pool.assetB !== undefined ? { assetB: pool.assetB } : {}),
    reserveA: pool.reserveA.toString(),
    reserveB: pool.reserveB.toString(),
    totalPoolShares: pool.totalPoolShares.toString(),
  };
}

function priceReport(price: PriceRatio): AmmPriceReport {
  return { n: price.n.toString(), d: price.d.toString() };
}

function pushFinding(
  findings: AmmFinding[],
  id: string,
  severity: AmmSeverity,
  code: string,
  message: string,
): void {
  findings.push({ id, severity, code, message });
}

function validatePoolState(pool: LiquidityPoolState, findings: AmmFinding[]): boolean {
  if (pool.reserveA < 0n || pool.reserveB < 0n || pool.totalPoolShares < 0n) {
    pushFinding(
      findings,
      'invalid-pool-state',
      'high',
      'INVALID_POOL_STATE',
      'Pool reserves and total pool shares must be non-negative',
    );
    return false;
  }
  if (pool.totalPoolShares === 0n) {
    if (pool.reserveA !== 0n || pool.reserveB !== 0n) {
      pushFinding(
        findings,
        'invalid-pool-state',
        'high',
        'INVALID_POOL_STATE',
        'An empty pool with zero total shares must have zero reserves',
      );
      return false;
    }
    return true;
  }
  if (pool.reserveA <= 0n || pool.reserveB <= 0n) {
    pushFinding(
      findings,
      'invalid-pool-state',
      'high',
      'INVALID_POOL_STATE',
      'A pool with outstanding shares must have positive reserves',
    );
    return false;
  }
  return true;
}

function firstBlockingCode(findings: AmmFinding[]): string {
  const blocking = findings.find(
    (finding) => finding.severity === 'high' && finding.code !== 'SANDWICH_RISK',
  ) as AmmFinding;
  return blocking.code;
}

function isSandwichFinding(finding: AmmFinding): boolean {
  return finding.code === 'SANDWICH_RISK';
}

export function simulateLiquidityPoolDeposit(
  op: DecodedLiquidityPoolDepositOp,
  poolInput: AmmPoolStateInput,
): AmmDepositReport {
  const pool = resolvePool(op.liquidityPoolId, poolInput);
  const findings: AmmFinding[] = [];
  const minValid = op.minPrice.n > 0n && op.minPrice.d > 0n;
  const maxValid = op.maxPrice.n > 0n && op.maxPrice.d > 0n;
  const amountInputsValid =
    op.maxAmountA > 0n &&
    op.maxAmountB > 0n &&
    op.maxAmountA <= INT64_MAX &&
    op.maxAmountB <= INT64_MAX;
  const priceBoundsValid =
    minValid && maxValid && op.minPrice.n * op.maxPrice.d <= op.maxPrice.n * op.minPrice.d;

  if (!minValid) {
    pushFinding(
      findings,
      'invalid-min-price',
      'high',
      LIQUIDITY_POOL_DEPOSIT_MALFORMED,
      `minPrice ${op.minPrice.n}/${op.minPrice.d} must have a positive numerator and denominator`,
    );
  }
  if (!maxValid) {
    pushFinding(
      findings,
      'invalid-max-price',
      'high',
      LIQUIDITY_POOL_DEPOSIT_MALFORMED,
      `maxPrice ${op.maxPrice.n}/${op.maxPrice.d} must have a positive numerator and denominator`,
    );
  }
  if (minValid && maxValid && !priceBoundsValid) {
    pushFinding(
      findings,
      'inverted-price-bounds',
      'high',
      LIQUIDITY_POOL_DEPOSIT_MALFORMED,
      `minPrice ${op.minPrice.n}/${op.minPrice.d} exceeds maxPrice ${op.maxPrice.n}/${op.maxPrice.d}`,
    );
  }
  if (!amountInputsValid) {
    pushFinding(
      findings,
      'invalid-max-amounts',
      'high',
      LIQUIDITY_POOL_DEPOSIT_MALFORMED,
      `maxAmountA ${op.maxAmountA} and maxAmountB ${op.maxAmountB} must be positive int64 values`,
    );
  }

  let sandwichRisk = false;
  if (isUnconstrainedMinPrice(op.minPrice)) {
    sandwichRisk = true;
    pushFinding(
      findings,
      'sandwich-unconstrained-min-price',
      'high',
      'SANDWICH_RISK',
      `minPrice ${op.minPrice.n}/${op.minPrice.d} leaves the lower price bound effectively unconstrained; a sandwich attacker can push the pool price against the deposit`,
    );
  }
  if (isUnconstrainedMaxPrice(op.maxPrice)) {
    sandwichRisk = true;
    pushFinding(
      findings,
      'sandwich-unconstrained-max-price',
      'high',
      'SANDWICH_RISK',
      `maxPrice ${op.maxPrice.n}/${op.maxPrice.d} leaves the upper price bound effectively unconstrained; a sandwich attacker can push the pool price against the deposit`,
    );
  }

  const poolValid = validatePoolState(pool, findings);
  let amountA = 0n;
  let amountB = 0n;
  let shares = 0n;
  let depositComputed = false;

  if (poolValid && amountInputsValid) {
    if (pool.totalPoolShares === 0n) {
      amountA = op.maxAmountA;
      amountB = op.maxAmountB;
      shares = isqrt(amountA * amountB);
      depositComputed = true;
    } else {
      const sharesA = (pool.totalPoolShares * op.maxAmountA) / pool.reserveA;
      const sharesB = (pool.totalPoolShares * op.maxAmountB) / pool.reserveB;
      const sharesAValid = sharesA <= INT64_MAX;
      const sharesBValid = sharesB <= INT64_MAX;
      if (sharesAValid && sharesBValid) {
        shares = sharesA < sharesB ? sharesA : sharesB;
      } else if (sharesAValid) {
        shares = sharesA;
      } else if (sharesBValid) {
        shares = sharesB;
      } else {
        pushFinding(
          findings,
          'deposit-shares-overflow',
          'high',
          LIQUIDITY_POOL_DEPOSIT_POOL_FULL,
          'Both deposit share calculations overflow int64',
        );
      }
      if (shares > 0n) {
        amountA = ceilDiv(shares * pool.reserveA, pool.totalPoolShares);
        amountB = ceilDiv(shares * pool.reserveB, pool.totalPoolShares);
      }
      depositComputed = true;
    }
  }

  const depositPrice =
    amountA > 0n && amountB > 0n ? reducePrice({ n: amountA, d: amountB }) : null;
  let spotPrice: PriceRatio | null = null;
  if (poolValid && pool.totalPoolShares > 0n) {
    spotPrice = reducePrice({ n: pool.reserveA, d: pool.reserveB });
  }

  const minPriceSatisfied =
    depositComputed &&
    minValid &&
    amountA > 0n &&
    amountB > 0n &&
    amountA * op.minPrice.d >= amountB * op.minPrice.n;
  const maxPriceSatisfied =
    depositComputed &&
    maxValid &&
    amountA > 0n &&
    amountB > 0n &&
    amountA * op.maxPrice.d <= amountB * op.maxPrice.n;
  const priceInBounds = priceBoundsValid && minPriceSatisfied && maxPriceSatisfied;

  if (poolValid && amountInputsValid && priceBoundsValid && depositComputed && !priceInBounds) {
    const priceText =
      depositPrice === null ? '0/0 (zero deposit amount)' : `${depositPrice.n}/${depositPrice.d}`;
    pushFinding(
      findings,
      'deposit-price-out-of-bounds',
      'high',
      LIQUIDITY_POOL_DEPOSIT_BAD_PRICE,
      `Deposit price ${priceText} is outside minPrice ${op.minPrice.n}/${op.minPrice.d} and maxPrice ${op.maxPrice.n}/${op.maxPrice.d}`,
    );
  }

  let spotPriceInBounds: boolean | null = null;
  if (spotPrice !== null && priceBoundsValid) {
    const aboveMin = pool.reserveA * op.minPrice.d >= pool.reserveB * op.minPrice.n;
    const belowMax = pool.reserveA * op.maxPrice.d <= pool.reserveB * op.maxPrice.n;
    spotPriceInBounds = aboveMin && belowMax;
    if (!spotPriceInBounds && priceInBounds) {
      pushFinding(
        findings,
        'spot-price-out-of-bounds',
        'medium',
        'SPOT_PRICE_OUT_OF_BOUNDS',
        `Spot price ${spotPrice.n}/${spotPrice.d} is outside minPrice ${op.minPrice.n}/${op.minPrice.d} and maxPrice ${op.maxPrice.n}/${op.maxPrice.d}`,
      );
    }
  } else if (spotPrice !== null) {
    spotPriceInBounds = false;
  }

  if (poolValid && depositComputed) {
    if (
      INT64_MAX - amountA < pool.reserveA ||
      INT64_MAX - amountB < pool.reserveB ||
      INT64_MAX - shares < pool.totalPoolShares
    ) {
      pushFinding(
        findings,
        'deposit-pool-full',
        'high',
        LIQUIDITY_POOL_DEPOSIT_POOL_FULL,
        'Adding the deposit would overflow a pool reserve or total pool shares past INT64_MAX',
      );
    }
  }

  const referencePrice = spotPrice ?? depositPrice;
  let toleranceBps: AmmToleranceReport | null = null;
  if (referencePrice !== null && priceBoundsValid) {
    const tolerance = computePriceToleranceBps(referencePrice, op.minPrice, op.maxPrice);
    toleranceBps = {
      lower: tolerance.lower.toString(),
      upper: tolerance.upper.toString(),
      band: tolerance.band.toString(),
    };
  }

  const wouldSucceed = !findings.some(
    (finding) => finding.severity === 'high' && !isSandwichFinding(finding),
  );
  const ok = wouldSucceed && !sandwichRisk;
  const resultCode = wouldSucceed ? LIQUIDITY_POOL_DEPOSIT_SUCCESS : firstBlockingCode(findings);
  const resultingPool =
    wouldSucceed && poolValid
      ? {
          ...pool,
          reserveA: pool.reserveA + amountA,
          reserveB: pool.reserveB + amountB,
          totalPoolShares: pool.totalPoolShares + shares,
        }
      : pool;

  return {
    kind: 'liquidityPoolDeposit',
    operationIndex: op.operationIndex,
    source: op.source,
    liquidityPoolId: op.liquidityPoolId,
    pool: poolReport(pool),
    maxAmountA: op.maxAmountA.toString(),
    maxAmountB: op.maxAmountB.toString(),
    minPrice: priceReport(op.minPrice),
    maxPrice: priceReport(op.maxPrice),
    amountA: amountA.toString(),
    amountB: amountB.toString(),
    sharesMinted: shares.toString(),
    depositPrice: depositPrice === null ? null : priceReport(depositPrice),
    spotPrice: spotPrice === null ? null : priceReport(spotPrice),
    minPriceSatisfied,
    maxPriceSatisfied,
    priceInBounds,
    spotPriceInBounds,
    toleranceBps,
    resultingPool: poolReport(resultingPool),
    resultCode,
    wouldSucceed,
    sandwichRisk,
    ok,
    findings,
  };
}

function payoutToleranceBps(amount: bigint, minimum: bigint): string | null {
  if (amount <= 0n) return null;
  return floorDiv((amount - minimum) * BPS_SCALE, amount).toString();
}

export function simulateLiquidityPoolWithdraw(
  op: DecodedLiquidityPoolWithdrawOp,
  poolInput: AmmPoolStateInput,
): AmmWithdrawReport {
  const pool = resolvePool(op.liquidityPoolId, poolInput);
  const findings: AmmFinding[] = [];
  const withdrawInputsValid = op.amount > 0n && op.amount <= INT64_MAX;

  if (!withdrawInputsValid) {
    pushFinding(
      findings,
      'invalid-withdraw-amount',
      'high',
      LIQUIDITY_POOL_WITHDRAW_MALFORMED,
      `Withdraw amount ${op.amount} must be a positive int64 value`,
    );
  }
  if (op.minAmountA < 0n) {
    pushFinding(
      findings,
      'invalid-min-amount-a',
      'high',
      LIQUIDITY_POOL_WITHDRAW_MALFORMED,
      `minAmountA ${op.minAmountA} must be non-negative`,
    );
  }
  if (op.minAmountB < 0n) {
    pushFinding(
      findings,
      'invalid-min-amount-b',
      'high',
      LIQUIDITY_POOL_WITHDRAW_MALFORMED,
      `minAmountB ${op.minAmountB} must be non-negative`,
    );
  }

  let sandwichRisk = false;
  if (op.minAmountA === 0n) {
    sandwichRisk = true;
    pushFinding(
      findings,
      'sandwich-zero-min-amount-a',
      'high',
      'SANDWICH_RISK',
      'minAmountA is 0, leaving no slippage protection on asset A; a sandwich attacker can reduce the withdrawal payout',
    );
  }
  if (op.minAmountB === 0n) {
    sandwichRisk = true;
    pushFinding(
      findings,
      'sandwich-zero-min-amount-b',
      'high',
      'SANDWICH_RISK',
      'minAmountB is 0, leaving no slippage protection on asset B; a sandwich attacker can reduce the withdrawal payout',
    );
  }

  const poolValid = validatePoolState(pool, findings);
  let payoutComputed = false;
  let amountA = 0n;
  let amountB = 0n;

  if (poolValid && pool.totalPoolShares === 0n) {
    pushFinding(
      findings,
      'withdraw-empty-pool',
      'high',
      LIQUIDITY_POOL_WITHDRAW_UNDERFUNDED,
      'Pool has no outstanding shares to withdraw',
    );
  } else if (poolValid && withdrawInputsValid && op.amount > pool.totalPoolShares) {
    pushFinding(
      findings,
      'withdraw-exceeds-shares',
      'high',
      LIQUIDITY_POOL_WITHDRAW_UNDERFUNDED,
      `Withdraw amount ${op.amount} exceeds total pool shares ${pool.totalPoolShares}`,
    );
  } else if (poolValid && withdrawInputsValid) {
    amountA = (op.amount * pool.reserveA) / pool.totalPoolShares;
    amountB = (op.amount * pool.reserveB) / pool.totalPoolShares;
    payoutComputed = true;
  }

  const minAmountASatisfied = payoutComputed && amountA >= op.minAmountA;
  const minAmountBSatisfied = payoutComputed && amountB >= op.minAmountB;

  if (payoutComputed && amountA < op.minAmountA) {
    pushFinding(
      findings,
      'withdraw-below-minimum-a',
      'high',
      LIQUIDITY_POOL_WITHDRAW_UNDER_MINIMUM,
      `Asset A payout ${amountA} is below minAmountA ${op.minAmountA}`,
    );
  }
  if (payoutComputed && amountB < op.minAmountB) {
    pushFinding(
      findings,
      'withdraw-below-minimum-b',
      'high',
      LIQUIDITY_POOL_WITHDRAW_UNDER_MINIMUM,
      `Asset B payout ${amountB} is below minAmountB ${op.minAmountB}`,
    );
  }

  const wouldSucceed = !findings.some(
    (finding) => finding.severity === 'high' && !isSandwichFinding(finding),
  );
  const ok = wouldSucceed && !sandwichRisk;
  const resultCode = wouldSucceed ? LIQUIDITY_POOL_WITHDRAW_SUCCESS : firstBlockingCode(findings);
  const resultingPool =
    wouldSucceed && poolValid
      ? {
          ...pool,
          reserveA: pool.reserveA - amountA,
          reserveB: pool.reserveB - amountB,
          totalPoolShares: pool.totalPoolShares - op.amount,
        }
      : pool;

  return {
    kind: 'liquidityPoolWithdraw',
    operationIndex: op.operationIndex,
    source: op.source,
    liquidityPoolId: op.liquidityPoolId,
    pool: poolReport(pool),
    sharesBurned: op.amount.toString(),
    minAmountA: op.minAmountA.toString(),
    minAmountB: op.minAmountB.toString(),
    amountA: amountA.toString(),
    amountB: amountB.toString(),
    minAmountASatisfied,
    minAmountBSatisfied,
    toleranceBpsA: payoutComputed ? payoutToleranceBps(amountA, op.minAmountA) : null,
    toleranceBpsB: payoutComputed ? payoutToleranceBps(amountB, op.minAmountB) : null,
    resultingPool: poolReport(resultingPool),
    resultCode,
    wouldSucceed,
    sandwichRisk,
    ok,
    findings,
  };
}

export function simulateLiquidityPoolOp(
  op: DecodedLiquidityPoolOp,
  pool: AmmPoolStateInput,
): AmmSimulationReport {
  return op.type === 'liquidityPoolDeposit'
    ? simulateLiquidityPoolDeposit(op, pool)
    : simulateLiquidityPoolWithdraw(op, pool);
}

function horizonId(record: Record<string, unknown>): string | undefined {
  return stringField(record, ['id', 'liquidity_pool_id', 'liquidityPoolId', 'pool_id', 'poolId']);
}

function horizonReserves(record: Record<string, unknown>): unknown[] | undefined {
  if (Array.isArray(record.reserves)) return record.reserves;
  if (Array.isArray(record.reserve)) return record.reserve;
  return undefined;
}

export function parsePoolSnapshot(raw: unknown, expectedPoolId?: string): LiquidityPoolState {
  if (!isRecord(raw)) throw new Error('Liquidity pool snapshot must be a JSON object');
  const snapshotId = horizonId(raw);
  if (
    expectedPoolId !== undefined &&
    snapshotId !== undefined &&
    snapshotId.toLowerCase() !== expectedPoolId.toLowerCase()
  ) {
    throw new Error(`Pool snapshot is for ${snapshotId}, not ${expectedPoolId}`);
  }
  const liquidityPoolId = snapshotId ?? expectedPoolId;
  if (liquidityPoolId === undefined) {
    throw new Error('Liquidity pool snapshot is missing a liquidity pool id');
  }
  const reserveList = horizonReserves(raw);
  if (reserveList !== undefined) {
    if (reserveList.length !== 2) {
      throw new Error('Horizon liquidity pool snapshot must contain exactly 2 reserves');
    }
    const entries = reserveList.map((entry, index) => {
      if (!isRecord(entry)) throw new Error(`Invalid reserve entry at index ${index}`);
      return entry;
    });
    const first = entries[0] as Record<string, unknown>;
    const second = entries[1] as Record<string, unknown>;
    const assetA = typeof first.asset === 'string' ? first.asset : undefined;
    const assetB = typeof second.asset === 'string' ? second.asset : undefined;
    const totalSharesRaw = amountField(raw, ['total_shares', 'totalShares', 'total_pool_shares']);
    if (totalSharesRaw === undefined) {
      throw new Error('Liquidity pool snapshot is missing total_shares');
    }
    return {
      liquidityPoolId,
      ...(assetA !== undefined ? { assetA } : {}),
      ...(assetB !== undefined ? { assetB } : {}),
      reserveA: parseDecimalAmount(first.amount, 'reserve A amount'),
      reserveB: parseDecimalAmount(second.amount, 'reserve B amount'),
      totalPoolShares: parseDecimalAmount(totalSharesRaw, 'total_shares'),
    };
  }
  const reserveA = amountField(raw, [
    'reserve_a',
    'reserveA',
    'reserve_a_stroops',
    'reserveAStroops',
  ]);
  const reserveB = amountField(raw, [
    'reserve_b',
    'reserveB',
    'reserve_b_stroops',
    'reserveBStroops',
  ]);
  const totalShares = amountField(raw, [
    'total_pool_shares',
    'totalPoolShares',
    'total_shares',
    'totalShares',
  ]);
  if (reserveA === undefined || reserveB === undefined || totalShares === undefined) {
    throw new Error('Liquidity pool snapshot must provide reserveA, reserveB and totalPoolShares');
  }
  const assetA = stringField(raw, ['asset_a', 'assetA']);
  const assetB = stringField(raw, ['asset_b', 'assetB']);
  return {
    liquidityPoolId,
    ...(assetA !== undefined ? { assetA } : {}),
    ...(assetB !== undefined ? { assetB } : {}),
    reserveA: parseAmount(reserveA as AmmAmount, 'reserveA'),
    reserveB: parseAmount(reserveB as AmmAmount, 'reserveB'),
    totalPoolShares: parseAmount(totalShares as AmmAmount, 'totalPoolShares'),
  };
}

export async function fetchLiquidityPoolState(
  poolId: string,
  options: AmmFetchOptions = {},
): Promise<LiquidityPoolState> {
  if (!/^[0-9a-f]{64}$/i.test(poolId)) {
    throw new Error(`${poolId} is not a valid 64-character hex liquidity pool id`);
  }
  const base = options.horizonUrl ?? DEFAULT_HORIZON;
  if (!/^https?:\/\//.test(base)) throw new Error('--horizon must be an http(s) URL');
  const url = new URL(`liquidity_pools/${poolId}`, base.endsWith('/') ? base : `${base}/`);
  const doFetch = options.fetch ?? fetch;
  const response = await doFetch(url, {
    headers: { Accept: 'application/json' },
    signal: AbortSignal.timeout(options.timeoutMs ?? 10_000),
  });
  if (response.status === 404) {
    throw new Error(`Liquidity pool ${poolId} was not found at ${base}`);
  }
  if (!response.ok) {
    throw new Error(`Horizon returned HTTP ${response.status} for ${url.pathname}`);
  }
  const body: unknown = await response.json();
  return parsePoolSnapshot(body, poolId);
}

function selectOperation<T extends DecodedLiquidityPoolOp>(
  operations: T[],
  poolId?: string,
  operationIndex?: number,
): T {
  if (operations.length === 0) {
    throw new Error(
      'Transaction envelope contains no LiquidityPoolDeposit or LiquidityPoolWithdraw operation',
    );
  }
  let candidates = operations;
  if (poolId !== undefined) {
    const normalized = poolId.toLowerCase();
    candidates = candidates.filter(
      (operation) => operation.liquidityPoolId.toLowerCase() === normalized,
    );
    if (candidates.length === 0) {
      throw new Error(
        `Transaction envelope contains no liquidity pool operation for pool ${poolId}`,
      );
    }
  }
  if (operationIndex !== undefined) {
    const selected = candidates.find((operation) => operation.operationIndex === operationIndex);
    if (selected === undefined) {
      throw new Error(
        `Transaction envelope contains no matching liquidity pool operation at index ${operationIndex}`,
      );
    }
    return selected;
  }
  return candidates[0] as T;
}

export function renderAmmReport(report: AmmSimulationReport): string {
  const lines: string[] = [];
  lines.push(
    `${report.kind === 'liquidityPoolDeposit' ? 'LiquidityPoolDeposit' : 'LiquidityPoolWithdraw'} simulation: ${report.liquidityPoolId}`,
  );
  lines.push(`  operation index: ${report.operationIndex}`);
  lines.push(`  source: ${report.source ?? 'unknown'}`);
  lines.push(
    `  pool reserves: ${stroopsToDecimal(BigInt(report.pool.reserveA))} A, ${stroopsToDecimal(BigInt(report.pool.reserveB))} B, total shares ${stroopsToDecimal(BigInt(report.pool.totalPoolShares))}`,
  );
  if (report.kind === 'liquidityPoolDeposit') {
    lines.push(
      `  maximum deposit: ${stroopsToDecimal(BigInt(report.maxAmountA))} A, ${stroopsToDecimal(BigInt(report.maxAmountB))} B`,
    );
    lines.push(
      `  simulated deposit: ${stroopsToDecimal(BigInt(report.amountA))} A, ${stroopsToDecimal(BigInt(report.amountB))} B, shares minted ${stroopsToDecimal(BigInt(report.sharesMinted))}`,
    );
    lines.push(
      `  price bounds: ${report.minPrice.n}/${report.minPrice.d} to ${report.maxPrice.n}/${report.maxPrice.d}`,
    );
    if (report.depositPrice !== null) {
      lines.push(`  deposit price: ${report.depositPrice.n}/${report.depositPrice.d}`);
    }
    if (report.spotPrice !== null) {
      lines.push(`  spot price: ${report.spotPrice.n}/${report.spotPrice.d}`);
    }
    lines.push(
      `  price in bounds: ${report.priceInBounds ? 'yes' : 'no'}${report.spotPriceInBounds === null ? '' : `, spot in bounds: ${report.spotPriceInBounds ? 'yes' : 'no'}`}`,
    );
    if (report.toleranceBps !== null) {
      lines.push(
        `  tolerance: lower ${report.toleranceBps.lower} bps, upper ${report.toleranceBps.upper} bps, band ${report.toleranceBps.band} bps`,
      );
    }
  } else {
    lines.push(`  shares burned: ${stroopsToDecimal(BigInt(report.sharesBurned))}`);
    lines.push(
      `  simulated payout: ${stroopsToDecimal(BigInt(report.amountA))} A, ${stroopsToDecimal(BigInt(report.amountB))} B`,
    );
    lines.push(
      `  minimum payout: ${stroopsToDecimal(BigInt(report.minAmountA))} A, ${stroopsToDecimal(BigInt(report.minAmountB))} B`,
    );
    lines.push(
      `  minimums satisfied: A ${report.minAmountASatisfied ? 'yes' : 'no'}, B ${report.minAmountBSatisfied ? 'yes' : 'no'}`,
    );
    lines.push(
      `  tolerance: A ${report.toleranceBpsA ?? 'n/a'} bps, B ${report.toleranceBpsB ?? 'n/a'} bps`,
    );
  }
  lines.push(`  result code: ${report.resultCode}`);
  lines.push('');
  if (report.findings.length > 0) {
    lines.push('Findings:');
    for (const finding of report.findings) {
      lines.push(`  - [${finding.severity}] ${finding.id}: ${finding.message}`);
    }
    lines.push('');
  }
  if (report.ok) {
    lines.push(
      'Result: OK. Rounded CAP-38 simulation succeeds and slippage protection is adequate.',
    );
  } else if (!report.wouldSucceed) {
    lines.push(`Result: FAIL. The operation would fail (${report.resultCode}).`);
  } else {
    lines.push('Result: RISKY. High-severity sandwich-attack risk detected.');
  }
  return `${lines.join('\n')}\n`;
}

export class AmmDepositWithdrawSimulator {
  constructor(private readonly fetchOptions: AmmFetchOptions = {}) {}

  decode(envelopeXdr: string): DecodedLiquidityPoolOp[] {
    return decodeLiquidityPoolOps(envelopeXdr);
  }

  fetchPool(poolId: string): Promise<LiquidityPoolState> {
    return fetchLiquidityPoolState(poolId, this.fetchOptions);
  }

  simulate(input: AmmSimulationInput): AmmSimulationReport {
    const operations = decodeLiquidityPoolOps(input.envelopeXdr);
    const operation = selectOperation(operations, input.poolId, input.operationIndex);
    return simulateLiquidityPoolOp(operation, input.pool);
  }

  simulateDeposit(
    envelopeXdr: string,
    pool: AmmPoolStateInput,
    operationIndex?: number,
  ): AmmDepositReport {
    const operations = decodeLiquidityPoolOps(envelopeXdr).filter(
      (operation): operation is DecodedLiquidityPoolDepositOp =>
        operation.type === 'liquidityPoolDeposit',
    );
    const operation = selectOperation(operations, undefined, operationIndex);
    return simulateLiquidityPoolDeposit(operation, pool);
  }

  simulateWithdraw(
    envelopeXdr: string,
    pool: AmmPoolStateInput,
    operationIndex?: number,
  ): AmmWithdrawReport {
    const operations = decodeLiquidityPoolOps(envelopeXdr).filter(
      (operation): operation is DecodedLiquidityPoolWithdrawOp =>
        operation.type === 'liquidityPoolWithdraw',
    );
    const operation = selectOperation(operations, undefined, operationIndex);
    return simulateLiquidityPoolWithdraw(operation, pool);
  }

  simulateAll(input: AmmSimulationInput): AmmSimulationReport[] {
    const operations = decodeLiquidityPoolOps(input.envelopeXdr);
    const pool = normalizePoolState(input.pool);
    let selected = operations;
    if (input.poolId !== undefined) {
      const normalized = input.poolId.toLowerCase();
      selected = selected.filter(
        (operation) => operation.liquidityPoolId.toLowerCase() === normalized,
      );
    }
    if (input.operationIndex !== undefined) {
      selected = selected.filter((operation) => operation.operationIndex === input.operationIndex);
    }
    if (
      input.poolId === undefined &&
      input.operationIndex === undefined &&
      pool.liquidityPoolId !== ''
    ) {
      const normalized = pool.liquidityPoolId.toLowerCase();
      selected = selected.filter(
        (operation) => operation.liquidityPoolId.toLowerCase() === normalized,
      );
    }
    if (selected.length === 0) {
      throw new Error('Transaction envelope contains no matching liquidity pool operations');
    }
    return selected.map((operation) => simulateLiquidityPoolOp(operation, input.pool));
  }

  async run(input: AmmRunInput): Promise<AmmSimulationReport> {
    if (input.pool !== undefined) {
      return this.simulate({
        envelopeXdr: input.envelopeXdr,
        pool: input.pool,
        ...(input.poolId !== undefined ? { poolId: input.poolId } : {}),
        ...(input.operationIndex !== undefined ? { operationIndex: input.operationIndex } : {}),
      });
    }
    const operations = decodeLiquidityPoolOps(input.envelopeXdr);
    const operation = selectOperation(operations, input.poolId, input.operationIndex);
    if (input.poolSnapshot !== undefined) {
      const pool = parsePoolSnapshot(input.poolSnapshot, input.poolId ?? operation.liquidityPoolId);
      return simulateLiquidityPoolOp(operation, pool);
    }
    const poolId = input.poolId ?? operation.liquidityPoolId;
    const pool = await this.fetchPool(poolId);
    return simulateLiquidityPoolOp(operation, pool);
  }

  async runAll(input: AmmRunInput): Promise<AmmSimulationReport[]> {
    if (input.pool !== undefined) {
      return this.simulateAll({
        envelopeXdr: input.envelopeXdr,
        pool: input.pool,
        ...(input.poolId !== undefined ? { poolId: input.poolId } : {}),
        ...(input.operationIndex !== undefined ? { operationIndex: input.operationIndex } : {}),
      });
    }
    const operations = decodeLiquidityPoolOps(input.envelopeXdr);
    const poolId = input.poolId ?? operations[0]?.liquidityPoolId;
    if (poolId === undefined) {
      throw new Error(
        'Transaction envelope contains no LiquidityPoolDeposit or LiquidityPoolWithdraw operation',
      );
    }
    const pool =
      input.poolSnapshot !== undefined
        ? parsePoolSnapshot(input.poolSnapshot, poolId)
        : await this.fetchPool(poolId);
    return this.simulateAll({
      envelopeXdr: input.envelopeXdr,
      pool,
      ...(input.poolId !== undefined ? { poolId: input.poolId } : {}),
      ...(input.operationIndex !== undefined ? { operationIndex: input.operationIndex } : {}),
    });
  }
}

export default AmmDepositWithdrawSimulator;

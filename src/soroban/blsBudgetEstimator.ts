/**
 * Soroban BLS12-381 host-function CPU and memory budget estimator.
 *
 * Protocol 22 (CAP-0059) added BLS12-381 host functions so contracts can verify
 * Groth16 proofs and aggregate BLS signatures on-chain. Multi-scalar
 * multiplications and pairings are the most expensive host calls Soroban
 * meters, and a verifier that sizes its public inputs or pairing count wrongly
 * aborts with a budget error on every call. This module prices a planned
 * workload statically, before deployment.
 *
 * Sources, all read at rs-soroban-env commit 112b5847f481773021267c94f099490ecb10df28:
 * - Cost parameters: `soroban-env-host/src/budget.rs`, `impl Default for
 *   BudgetImpl` (`cpu.const_term`, `cpu.lin_term`, `mem.const_term`,
 *   `mem.lin_term` for every `ContractCostType::Bls12381*`). The file notes
 *   these defaults are for local testing and that a network applies the
 *   `ContractCostParams` config settings stored on-chain, so every parameter
 *   can be overridden.
 * - Formula: `soroban-env-host/src/budget/model.rs`. `lin_term` is a
 *   `ScaledU64` scaled by 2^COST_MODEL_LIN_TERM_SCALE_BITS (7), and
 *   `cost = const * I + ((lin * n * I) >> 7)` for `I` iterations of input `n`.
 * - What each host function charges: `soroban-env-host/src/host.rs` (the
 *   `bls12_381_*` functions) and `soroban-env-host/src/crypto/bls12_381.rs`:
 *   every input point is decoded (`Bls12381DecodeFp` per 48-byte Fp unit),
 *   checked on curve, and checked in the subgroup where the function requires
 *   it; scalars are converted with `Bls12381FrFromU256`; projective results
 *   are converted to affine and encoded (`Bls12381EncodeFp` per Fp unit).
 *   `hash_to_curve` charges message bytes plus 5 (G1) or 9 (G2) passes over
 *   the DST.
 * - Host import codes: `soroban-env-common/env.json`, module `crypto`
 *   (export `c`).
 * - CAP-0059 (stellar-protocol `core/cap-0059.md`) states MSM and pairing are
 *   linear in the number of input pairs and hash-to-curve linear in bytes.
 * - Per-transaction limits: Stellar docs `snippets/network-settings/
 *   transaction-limits.mdx` (mainnet, 2026-12-03): `tx_max_instructions`
 *   400,000,000 and `tx_memory_limit` 41,943,040 bytes.
 *
 * The lower envelope sums only the BLS cost types the host charges. Generic
 * charges (`MemAlloc`, `MemCmp`, object conversion, VM dispatch) are not
 * modelled, so the upper envelope adds a configurable margin, 20% by default.
 */
import type { Diagnostic } from '../types.js';

export const BLS_BUDGET_CPU_OVER_LIMIT_RULE = 'soroban/bls-budget-cpu-over-limit';
export const BLS_BUDGET_CPU_NEAR_LIMIT_RULE = 'soroban/bls-budget-cpu-near-limit';
export const BLS_BUDGET_MEM_OVER_LIMIT_RULE = 'soroban/bls-budget-mem-over-limit';
export const BLS_BUDGET_MEM_NEAR_LIMIT_RULE = 'soroban/bls-budget-mem-near-limit';

export const BLS_BUDGET_RULES = [
  BLS_BUDGET_CPU_OVER_LIMIT_RULE,
  BLS_BUDGET_CPU_NEAR_LIMIT_RULE,
  BLS_BUDGET_MEM_OVER_LIMIT_RULE,
  BLS_BUDGET_MEM_NEAR_LIMIT_RULE,
] as const;

/** `COST_MODEL_LIN_TERM_SCALE_BITS` in soroban-env-host `budget/model.rs`. */
export const COST_MODEL_LIN_TERM_SCALE_BITS = 7n;

/** One cost type's parameters. `cpuLin` and `memLin` are scaled by 2^7, as stored on-chain. */
export interface CostParams {
  cpuConst: number;
  cpuLin: number;
  memConst: number;
  memLin: number;
}

const c = (cpuConst: number, cpuLin = 0, memConst = 0, memLin = 0): CostParams => ({
  cpuConst,
  cpuLin,
  memConst,
  memLin,
});

/** Default calibrated parameters from soroban-env-host `budget.rs` (see header). */
export const DEFAULT_BLS_COST_PARAMS = {
  Bls12381EncodeFp: c(661),
  Bls12381DecodeFp: c(985),
  Bls12381G1CheckPointOnCurve: c(1934),
  Bls12381G1CheckPointInSubgroup: c(730510),
  Bls12381G2CheckPointOnCurve: c(5921),
  Bls12381G2CheckPointInSubgroup: c(1057822),
  Bls12381G1ProjectiveToAffine: c(92642),
  Bls12381G2ProjectiveToAffine: c(100742),
  Bls12381G1Add: c(7689),
  Bls12381G1Mul: c(3110211),
  Bls12381G1Msm: c(2347584, 94135478, 109494, 266603),
  Bls12381MapFpToG1: c(1020885, 0, 2776, 0),
  Bls12381HashToG1: c(2638451, 6803, 5896, 0),
  Bls12381G2Add: c(25207),
  Bls12381G2Mul: c(9836091),
  Bls12381G2Msm: c(7663880, 298580871, 219654, 266603),
  Bls12381MapFp2ToG2: c(1856539, 0, 1672, 0),
  Bls12381HashToG2: c(6315452, 7232, 3960, 0),
  Bls12381Pairing: c(10558948, 632860943, 2204, 9340474),
  Bls12381FrFromU256: c(1994),
  Bls12381FrToU256: c(1155, 0, 248, 0),
  Bls12381FrAddSub: c(74),
  Bls12381FrMul: c(332),
  Bls12381FrPow: c(691, 74558, 0, 128),
  Bls12381FrInv: c(35421),
} satisfies Record<string, CostParams>;

export type BlsCostType = keyof typeof DEFAULT_BLS_COST_PARAMS;
export type BlsCostTable = Record<BlsCostType, CostParams>;

/** Field export codes of the BLS functions in env.json module `c` (crypto). */
export const BLS_HOST_FUNCTION_IMPORTS: Record<string, string> = {
  '4': 'bls12_381_check_g1_is_in_subgroup',
  '5': 'bls12_381_g1_add',
  '6': 'bls12_381_g1_mul',
  '7': 'bls12_381_g1_msm',
  '8': 'bls12_381_map_fp_to_g1',
  '9': 'bls12_381_hash_to_g1',
  a: 'bls12_381_check_g2_is_in_subgroup',
  b: 'bls12_381_g2_add',
  c: 'bls12_381_g2_mul',
  d: 'bls12_381_g2_msm',
  e: 'bls12_381_map_fp2_to_g2',
  f: 'bls12_381_hash_to_g2',
  g: 'bls12_381_multi_pairing_check',
  h: 'bls12_381_fr_add',
  i: 'bls12_381_fr_sub',
  j: 'bls12_381_fr_mul',
  k: 'bls12_381_fr_pow',
  l: 'bls12_381_fr_inv',
  // Protocol 26 additions.
  x: 'bls12_381_g1_is_on_curve',
  y: 'bls12_381_g2_is_on_curve',
};

/** The env.json module export name of the crypto host module. */
export const CRYPTO_MODULE = 'c';

export interface TxLimits {
  txMaxInstructions: number;
  txMemoryLimit: number;
}

/** Mainnet per-transaction limits, Stellar docs as of 2026-12-03. */
export const DEFAULT_TX_LIMITS: TxLimits = {
  txMaxInstructions: 400_000_000,
  txMemoryLimit: 41_943_040,
};

export interface Cost {
  cpu: bigint;
  mem: bigint;
}

/** soroban-env-host `CostModel::evaluate`: `const * I + ((lin * n * I) >> 7)`. */
export function evaluateCost(params: CostParams, input?: number, iterations = 1): Cost {
  const i = BigInt(iterations);
  const term = (constant: number, linear: number): bigint => {
    let total = BigInt(constant) * i;
    if (input !== undefined && linear !== 0) {
      total += (BigInt(linear) * BigInt(input) * i) >> COST_MODEL_LIN_TERM_SCALE_BITS;
    }
    return total;
  };
  return { cpu: term(params.cpuConst, params.cpuLin), mem: term(params.memConst, params.memLin) };
}

export interface HostCallArgs {
  /** Number of points for MSM, or of (G1, G2) pairs for a multi-pairing check. */
  size?: number;
  msgBytes?: number;
  dstBytes?: number;
  /** Bits in the u64 exponent of `fr_pow`, excluding leading zeros. */
  exponentBits?: number;
}

/** 48-byte Fp units in a serialized point: G1 is 96 bytes, G2 is 192 bytes. */
const G1_FP_UNITS = 2;
const G2_FP_UNITS = 4;

type Charge = [BlsCostType, number?, number?];

function add(total: Cost, next: Cost): Cost {
  return { cpu: total.cpu + next.cpu, mem: total.mem + next.mem };
}

function checkCount(value: number, what: string): number {
  if (!Number.isSafeInteger(value) || value < 0) {
    throw new Error(`${what} must be a non-negative integer, got ${value}`);
  }
  return value;
}

/** The cost-type charges one host call makes, following host.rs and crypto/bls12_381.rs. */
function chargesFor(hostFunction: string, args: HostCallArgs): Charge[] {
  const size = args.size ?? 1;
  const g1In = (check: 'curve' | 'subgroup', n = 1): Charge[] => [
    ['Bls12381DecodeFp', undefined, G1_FP_UNITS * n],
    ['Bls12381G1CheckPointOnCurve', undefined, n],
    ...(check === 'subgroup' ? [['Bls12381G1CheckPointInSubgroup', undefined, n] as Charge] : []),
  ];
  const g2In = (check: 'curve' | 'subgroup', n = 1): Charge[] => [
    ['Bls12381DecodeFp', undefined, G2_FP_UNITS * n],
    ['Bls12381G2CheckPointOnCurve', undefined, n],
    ...(check === 'subgroup' ? [['Bls12381G2CheckPointInSubgroup', undefined, n] as Charge] : []),
  ];
  const g1Out: Charge[] = [
    ['Bls12381G1ProjectiveToAffine'],
    ['Bls12381EncodeFp', undefined, G1_FP_UNITS],
  ];
  const g2Out: Charge[] = [
    ['Bls12381G2ProjectiveToAffine'],
    ['Bls12381EncodeFp', undefined, G2_FP_UNITS],
  ];
  const hashed = (passes: number): number =>
    checkCount(args.msgBytes ?? 32, 'msgBytes') +
    passes * checkCount(args.dstBytes ?? 43, 'dstBytes');

  switch (hostFunction) {
    case 'bls12_381_g1_add':
      return [...g1In('curve', 2), ['Bls12381G1Add'], ...g1Out];
    case 'bls12_381_g1_mul':
      return [...g1In('subgroup'), ['Bls12381FrFromU256'], ['Bls12381G1Mul'], ...g1Out];
    case 'bls12_381_g1_msm':
      return [
        ...g1In('subgroup', size),
        ['Bls12381FrFromU256', undefined, size],
        ['Bls12381G1Msm', size],
        ...g1Out,
      ];
    case 'bls12_381_g2_add':
      return [...g2In('curve', 2), ['Bls12381G2Add'], ...g2Out];
    case 'bls12_381_g2_mul':
      return [...g2In('subgroup'), ['Bls12381FrFromU256'], ['Bls12381G2Mul'], ...g2Out];
    case 'bls12_381_g2_msm':
      return [
        ...g2In('subgroup', size),
        ['Bls12381FrFromU256', undefined, size],
        ['Bls12381G2Msm', size],
        ...g2Out,
      ];
    case 'bls12_381_multi_pairing_check':
      if (size < 1) throw new Error('multi_pairing_check needs at least 1 (G1, G2) pair');
      return [...g1In('subgroup', size), ...g2In('subgroup', size), ['Bls12381Pairing', size]];
    case 'bls12_381_map_fp_to_g1':
      return [
        ['Bls12381DecodeFp'],
        ['Bls12381MapFpToG1'],
        ['Bls12381EncodeFp', undefined, G1_FP_UNITS],
      ];
    case 'bls12_381_map_fp2_to_g2':
      return [
        ['Bls12381DecodeFp', undefined, 2],
        ['Bls12381MapFp2ToG2'],
        ['Bls12381EncodeFp', undefined, G2_FP_UNITS],
      ];
    case 'bls12_381_hash_to_g1':
      return [
        ['Bls12381HashToG1', hashed(5)],
        ['Bls12381EncodeFp', undefined, G1_FP_UNITS],
      ];
    case 'bls12_381_hash_to_g2':
      return [
        ['Bls12381HashToG2', hashed(9)],
        ['Bls12381EncodeFp', undefined, G2_FP_UNITS],
      ];
    case 'bls12_381_check_g1_is_in_subgroup':
      return g1In('subgroup');
    case 'bls12_381_check_g2_is_in_subgroup':
      return g2In('subgroup');
    case 'bls12_381_g1_is_on_curve':
      return g1In('curve');
    case 'bls12_381_g2_is_on_curve':
      return g2In('curve');
    case 'bls12_381_fr_add':
    case 'bls12_381_fr_sub':
      return [['Bls12381FrFromU256', undefined, 2], ['Bls12381FrAddSub'], ['Bls12381FrToU256']];
    case 'bls12_381_fr_mul':
      return [['Bls12381FrFromU256', undefined, 2], ['Bls12381FrMul'], ['Bls12381FrToU256']];
    case 'bls12_381_fr_pow':
      return [
        ['Bls12381FrFromU256'],
        ['Bls12381FrPow', checkCount(args.exponentBits ?? 64, 'exponentBits')],
        ['Bls12381FrToU256'],
      ];
    case 'bls12_381_fr_inv':
      return [['Bls12381FrFromU256'], ['Bls12381FrInv'], ['Bls12381FrToU256']];
    default:
      throw new Error(`Unknown BLS12-381 host function: ${hostFunction}`);
  }
}

/** CPU and memory charged by one call of a BLS12-381 host function. */
export function hostCallCost(
  hostFunction: string,
  args: HostCallArgs,
  params: BlsCostTable = DEFAULT_BLS_COST_PARAMS,
): Cost {
  return chargesFor(hostFunction, args).reduce<Cost>(
    (total, [type, input, iterations]) => add(total, evaluateCost(params[type], input, iterations)),
    { cpu: 0n, mem: 0n },
  );
}

export interface HashInput {
  msgBytes: number;
  dstBytes: number;
}

/** Host calls one contract invocation makes. Arrays list one size per call. */
export interface BlsWorkload {
  g1Add?: number;
  g1Mul?: number;
  g1Msm?: number[];
  g2Add?: number;
  g2Mul?: number;
  g2Msm?: number[];
  /** (G1, G2) pairs per `multi_pairing_check` call. */
  pairings?: number[];
  mapFpToG1?: number;
  mapFp2ToG2?: number;
  hashToG1?: HashInput[];
  hashToG2?: HashInput[];
  g1SubgroupChecks?: number;
  g2SubgroupChecks?: number;
  g1OnCurveChecks?: number;
  g2OnCurveChecks?: number;
  frAdd?: number;
  frSub?: number;
  frMul?: number;
  frInv?: number;
  /** Exponent bit length per `fr_pow` call. */
  frPow?: number[];
}

/**
 * Groth16 verification with `publicInputs` public inputs: `vk_x` is the
 * linear combination of the `IC` points (one MSM over the inputs plus the
 * constant `IC[0]` added), then one multi-pairing check over four pairs:
 * e(-A, B) e(alpha, beta) e(vk_x, gamma) e(C, delta) == 1.
 */
export function groth16Workload(publicInputs: number): BlsWorkload {
  if (!Number.isSafeInteger(publicInputs) || publicInputs < 0) {
    throw new Error('Groth16 public inputs must be a non-negative integer');
  }
  return {
    g1Add: 1,
    ...(publicInputs > 0 ? { g1Msm: [publicInputs] } : {}),
    pairings: [4],
  };
}

/**
 * Aggregate BLS (min-pk: public keys in G1, signatures in G2) over one message
 * from `signers` signers: add the public keys, hash the message to G2 with the
 * standard 43-byte ciphersuite DST, and check e(pk, H(m)) == e(g1, sig).
 */
export function thresholdBlsWorkload(signers: number, msgBytes = 32): BlsWorkload {
  if (!Number.isSafeInteger(signers) || signers < 1) {
    throw new Error('Threshold BLS needs at least one signer');
  }
  return {
    ...(signers > 1 ? { g1Add: signers - 1 } : {}),
    hashToG2: [{ msgBytes, dstBytes: 43 }],
    pairings: [2],
  };
}

export interface PricedCall {
  hostFunction: string;
  count: number;
  size?: number;
  cpu: bigint;
  mem: bigint;
}

export interface WasmBlsImport {
  module: string;
  field: string;
  hostFunction: string;
}

export interface Envelope {
  lower: bigint;
  upper: bigint;
}

export interface BlsBudgetEstimate {
  calls: PricedCall[];
  cpu: Envelope;
  mem: Envelope;
  limits: TxLimits;
  /** Upper CPU envelope as basis points of the transaction limit. */
  cpuUtilizationBps: number;
  memUtilizationBps: number;
  /** No envelope's lower bound is over a limit. */
  fits: boolean;
  diagnostics: Diagnostic[];
  recommendations: string[];
  wasmImports?: WasmBlsImport[];
}

export interface BlsBudgetOptions {
  /** Partial overrides per cost type, e.g. from a newer network's ContractCostParams. */
  costParams?: Partial<Record<BlsCostType, Partial<CostParams>>>;
  limits?: Partial<TxLimits>;
  /** Allowance for unmodelled host charges, in basis points. Default 2000 (20%). */
  overheadMarginBps?: number;
}

/** Workload fields in pricing order, with the host function each maps to. */
const COUNTED: [keyof BlsWorkload, string][] = [
  ['g1Add', 'bls12_381_g1_add'],
  ['g1Mul', 'bls12_381_g1_mul'],
  ['g1Msm', 'bls12_381_g1_msm'],
  ['g2Add', 'bls12_381_g2_add'],
  ['g2Mul', 'bls12_381_g2_mul'],
  ['g2Msm', 'bls12_381_g2_msm'],
  ['mapFpToG1', 'bls12_381_map_fp_to_g1'],
  ['mapFp2ToG2', 'bls12_381_map_fp2_to_g2'],
  ['hashToG1', 'bls12_381_hash_to_g1'],
  ['hashToG2', 'bls12_381_hash_to_g2'],
  ['pairings', 'bls12_381_multi_pairing_check'],
  ['g1SubgroupChecks', 'bls12_381_check_g1_is_in_subgroup'],
  ['g2SubgroupChecks', 'bls12_381_check_g2_is_in_subgroup'],
  ['g1OnCurveChecks', 'bls12_381_g1_is_on_curve'],
  ['g2OnCurveChecks', 'bls12_381_g2_is_on_curve'],
  ['frAdd', 'bls12_381_fr_add'],
  ['frSub', 'bls12_381_fr_sub'],
  ['frMul', 'bls12_381_fr_mul'],
  ['frInv', 'bls12_381_fr_inv'],
  ['frPow', 'bls12_381_fr_pow'],
];

const bps = (value: bigint, limit: number): number => Number((value * 10_000n) / BigInt(limit));

export class SorobanBlsBudgetEstimator {
  readonly params: BlsCostTable;
  readonly limits: TxLimits;
  readonly overheadMarginBps: number;

  constructor(options: BlsBudgetOptions = {}) {
    const params = { ...DEFAULT_BLS_COST_PARAMS } as BlsCostTable;
    for (const [type, override] of Object.entries(options.costParams ?? {})) {
      if (!(type in DEFAULT_BLS_COST_PARAMS)) throw new Error(`Unknown cost type: ${type}`);
      for (const value of Object.values(override ?? {})) {
        if (!Number.isSafeInteger(value) || value < 0) {
          throw new Error(`Cost parameters for ${type} must be non-negative integers`);
        }
      }
      params[type as BlsCostType] = { ...params[type as BlsCostType], ...override };
    }
    this.params = params;
    this.limits = { ...DEFAULT_TX_LIMITS, ...options.limits };
    for (const limit of Object.values(this.limits)) {
      if (!Number.isSafeInteger(limit) || limit <= 0) {
        throw new Error('Transaction limits must be positive integers');
      }
    }
    this.overheadMarginBps = options.overheadMarginBps ?? 2000;
    if (!Number.isSafeInteger(this.overheadMarginBps) || this.overheadMarginBps < 0) {
      throw new Error('overheadMarginBps must be a non-negative integer margin');
    }
  }

  /** Prices a workload; pass the contract WASM to also list the BLS functions it imports. */
  estimate(workload: BlsWorkload, wasm?: Uint8Array): BlsBudgetEstimate {
    const calls: PricedCall[] = [];
    for (const [field, hostFunction] of COUNTED) {
      const value = workload[field];
      if (value === undefined) continue;
      if (Array.isArray(value)) {
        for (const entry of value) {
          let args: HostCallArgs;
          if (typeof entry !== 'number')
            args = { msgBytes: entry.msgBytes, dstBytes: entry.dstBytes };
          else if (field === 'frPow') args = { exponentBits: checkCount(entry, `${field} entry`) };
          else args = { size: checkCount(entry, `${field} entry`) };
          const cost = hostCallCost(hostFunction, args, this.params);
          calls.push({
            hostFunction,
            count: 1,
            ...(args.size === undefined ? {} : { size: args.size }),
            ...cost,
          });
        }
      } else {
        const count = checkCount(value, field);
        if (count === 0) continue;
        const one = hostCallCost(hostFunction, {}, this.params);
        calls.push({
          hostFunction,
          count,
          cpu: one.cpu * BigInt(count),
          mem: one.mem * BigInt(count),
        });
      }
    }

    const lower = calls.reduce<Cost>((total, call) => add(total, call), { cpu: 0n, mem: 0n });
    const margin = BigInt(10_000 + this.overheadMarginBps);
    const upper = { cpu: (lower.cpu * margin) / 10_000n, mem: (lower.mem * margin) / 10_000n };

    const diagnostics: Diagnostic[] = [];
    const check = (
      dimension: 'CPU instructions' | 'memory bytes',
      low: bigint,
      high: bigint,
      limit: number,
      overRule: string,
      nearRule: string,
    ): void => {
      if (low > BigInt(limit)) {
        diagnostics.push({
          rule: overRule,
          severity: 'error',
          category: 'network',
          message: `BLS12-381 workload needs at least ${low} ${dimension}, over the ${limit} per-transaction limit`,
          suggestion: 'Reduce the MSM sizes or pairing count until the lower envelope fits.',
        });
      } else if (high > BigInt(limit)) {
        diagnostics.push({
          rule: nearRule,
          severity: 'warning',
          category: 'network',
          message: `BLS12-381 workload may need up to ${high} ${dimension}, over the ${limit} per-transaction limit once host overhead is added`,
          suggestion: 'Simulate the transaction to read the exact budget before deploying.',
        });
      }
    };
    check(
      'CPU instructions',
      lower.cpu,
      upper.cpu,
      this.limits.txMaxInstructions,
      BLS_BUDGET_CPU_OVER_LIMIT_RULE,
      BLS_BUDGET_CPU_NEAR_LIMIT_RULE,
    );
    check(
      'memory bytes',
      lower.mem,
      upper.mem,
      this.limits.txMemoryLimit,
      BLS_BUDGET_MEM_OVER_LIMIT_RULE,
      BLS_BUDGET_MEM_NEAR_LIMIT_RULE,
    );

    const recommendations: string[] = [];
    const pairingCalls = workload.pairings ?? [];
    if (pairingCalls.length > 1) {
      const pairs = pairingCalls.reduce((sum, n) => sum + n, 0);
      const separate = pairingCalls.reduce(
        (sum, n) => sum + evaluateCost(this.params.Bls12381Pairing, n).cpu,
        0n,
      );
      const batched = evaluateCost(this.params.Bls12381Pairing, pairs).cpu;
      recommendations.push(
        `Batch the ${pairingCalls.length} pairing checks into a single multi_pairing_check over ${pairs} pairs to pay the fixed pairing cost once (saves ${separate - batched} CPU instructions).`,
      );
    }
    const largestMsm = Math.max(0, ...(workload.g1Msm ?? []), ...(workload.g2Msm ?? []));
    if (diagnostics.some((d) => d.severity === 'error') && largestMsm > 0) {
      const perPoint =
        hostCallCost('bls12_381_g1_msm', { size: 2 }, this.params).cpu -
        hostCallCost('bls12_381_g1_msm', { size: 1 }, this.params).cpu;
      recommendations.push(
        `Reduce the public inputs: each extra MSM point costs about ${perPoint} CPU instructions in G1. Hash the public inputs into one field element where the circuit allows it.`,
      );
    }
    if ((workload.g1Mul ?? 0) > 1) {
      recommendations.push(
        'Replace repeated bls12_381_g1_mul calls and the additions that follow with one bls12_381_g1_msm.',
      );
    }
    if ((workload.g2Mul ?? 0) > 1) {
      recommendations.push(
        'Replace repeated bls12_381_g2_mul calls and the additions that follow with one bls12_381_g2_msm.',
      );
    }

    let wasmImports: WasmBlsImport[] | undefined;
    if (wasm !== undefined) {
      wasmImports = scanWasmBlsImports(wasm);
      const priced = new Set(calls.map((call) => call.hostFunction));
      const unpriced = wasmImports
        .map((entry) => entry.hostFunction)
        .filter((name) => !priced.has(name));
      if (unpriced.length > 0) {
        recommendations.push(
          `The contract imports ${unpriced.join(', ')} but the workload does not price them; add their sizes for a complete estimate.`,
        );
      }
    }

    return {
      calls,
      cpu: { lower: lower.cpu, upper: upper.cpu },
      mem: { lower: lower.mem, upper: upper.mem },
      limits: this.limits,
      cpuUtilizationBps: bps(upper.cpu, this.limits.txMaxInstructions),
      memUtilizationBps: bps(upper.mem, this.limits.txMemoryLimit),
      fits: !diagnostics.some((diagnostic) => diagnostic.severity === 'error'),
      diagnostics,
      recommendations,
      ...(wasmImports === undefined ? {} : { wasmImports }),
    };
  }
}

export function estimateBlsBudget(
  workload: BlsWorkload,
  options: BlsBudgetOptions = {},
): BlsBudgetEstimate {
  return new SorobanBlsBudgetEstimator(options).estimate(workload);
}

// ---------------------------------------------------------------------------
// WASM import table
// ---------------------------------------------------------------------------

class WasmReader {
  constructor(
    private readonly bytes: Uint8Array,
    public pos: number,
    private readonly end: number,
  ) {}

  byte(): number {
    if (this.pos >= this.end) throw new Error('Malformed WASM: unexpected end of section');
    return this.bytes[this.pos++] as number;
  }

  u32(): number {
    let value = 0;
    let shift = 0;
    for (;;) {
      const byte = this.byte();
      value |= (byte & 0x7f) << shift;
      if ((byte & 0x80) === 0) return value >>> 0;
      shift += 7;
      if (shift > 28) throw new Error('Malformed WASM: LEB128 value too long');
    }
  }

  name(): string {
    const length = this.u32();
    if (this.pos + length > this.end) throw new Error('Malformed WASM: name past section end');
    const text = Buffer.from(this.bytes.subarray(this.pos, this.pos + length)).toString('utf8');
    this.pos += length;
    return text;
  }

  limits(): void {
    const flags = this.byte();
    this.u32();
    if ((flags & 0x01) !== 0) this.u32();
  }
}

/** Lists the BLS12-381 host functions a Soroban contract imports. Never executes the module. */
export function scanWasmBlsImports(wasm: Uint8Array): WasmBlsImport[] {
  const magic = [0x00, 0x61, 0x73, 0x6d];
  if (wasm.length < 8 || magic.some((byte, index) => wasm[index] !== byte)) {
    throw new Error('Not a WASM module: missing the \\0asm header');
  }
  const found: WasmBlsImport[] = [];
  let pos = 8;
  while (pos < wasm.length) {
    const header = new WasmReader(wasm, pos, wasm.length);
    const id = header.byte();
    const size = header.u32();
    const start = header.pos;
    const end = start + size;
    if (end > wasm.length) throw new Error('Malformed WASM: section past end of module');
    if (id === 2) {
      const reader = new WasmReader(wasm, start, end);
      const count = reader.u32();
      for (let index = 0; index < count; index++) {
        const module = reader.name();
        const field = reader.name();
        const kind = reader.byte();
        if (kind === 0x00) {
          reader.u32();
          const hostFunction = BLS_HOST_FUNCTION_IMPORTS[field];
          if (module === CRYPTO_MODULE && hostFunction !== undefined) {
            found.push({ module, field, hostFunction });
          }
        } else if (kind === 0x01) {
          reader.byte();
          reader.limits();
        } else if (kind === 0x02) {
          reader.limits();
        } else if (kind === 0x03) {
          reader.byte();
          reader.byte();
        } else {
          throw new Error(`Malformed WASM: unknown import kind ${kind}`);
        }
      }
    }
    pos = end;
  }
  return found;
}

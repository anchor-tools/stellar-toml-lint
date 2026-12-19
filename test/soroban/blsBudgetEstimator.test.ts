import { describe, expect, it } from 'vitest';
import {
  BLS_BUDGET_CPU_NEAR_LIMIT_RULE,
  BLS_BUDGET_CPU_OVER_LIMIT_RULE,
  BLS_BUDGET_MEM_OVER_LIMIT_RULE,
  BLS_HOST_FUNCTION_IMPORTS,
  DEFAULT_BLS_COST_PARAMS,
  DEFAULT_TX_LIMITS,
  SorobanBlsBudgetEstimator,
  estimateBlsBudget,
  evaluateCost,
  groth16Workload,
  hostCallCost,
  scanWasmBlsImports,
  thresholdBlsWorkload,
} from '../../src/soroban/blsBudgetEstimator.js';

const rules = (diagnostics: { rule: string }[]): string[] => diagnostics.map((d) => d.rule);

/** Builds a minimal WASM module whose import section holds the given (module, field) functions. */
function wasmWithImports(imports: [string, string][], others: number[][] = []): Buffer {
  const name = (text: string): number[] => [text.length, ...Buffer.from(text)];
  const entries = imports.flatMap(([module, field]) => [
    ...name(module),
    ...name(field),
    0x00,
    0x00,
  ]);
  const importSection = [imports.length + others.length, ...entries, ...others.flat()];
  const typeSection = [0x01, 0x04, 0x01, 0x60, 0x00, 0x00];
  return Buffer.from([
    0x00,
    0x61,
    0x73,
    0x6d,
    0x01,
    0x00,
    0x00,
    0x00,
    ...typeSection,
    0x00,
    0x03,
    0x01,
    0x78,
    0x00, // custom section, skipped
    0x02,
    importSection.length,
    ...importSection,
  ]);
}

describe('cost model constants (rs-soroban-env budget.rs @ 112b584)', () => {
  it('encodes the calibrated BLS12-381 default parameters', () => {
    expect(DEFAULT_BLS_COST_PARAMS.Bls12381G1Msm).toEqual({
      cpuConst: 2347584,
      cpuLin: 94135478,
      memConst: 109494,
      memLin: 266603,
    });
    expect(DEFAULT_BLS_COST_PARAMS.Bls12381Pairing).toEqual({
      cpuConst: 10558948,
      cpuLin: 632860943,
      memConst: 2204,
      memLin: 9340474,
    });
    expect(DEFAULT_BLS_COST_PARAMS.Bls12381G2Msm.cpuLin).toBe(298580871);
    expect(DEFAULT_BLS_COST_PARAMS.Bls12381G1CheckPointInSubgroup.cpuConst).toBe(730510);
    expect(Object.keys(DEFAULT_BLS_COST_PARAMS)).toHaveLength(25);
  });

  it('evaluates cost = const * I + ((lin * n * I) >> 7) exactly', () => {
    const g1Msm = DEFAULT_BLS_COST_PARAMS.Bls12381G1Msm;
    expect(evaluateCost(g1Msm, 1)).toEqual({
      cpu: 2347584n + ((94135478n * 1n) >> 7n),
      mem: 109494n + ((266603n * 1n) >> 7n),
    });
    expect(evaluateCost(g1Msm, 10, 3)).toEqual({
      cpu: 2347584n * 3n + ((94135478n * 10n * 3n) >> 7n),
      mem: 109494n * 3n + ((266603n * 10n * 3n) >> 7n),
    });
    // A constant-only cost type ignores the input.
    expect(evaluateCost(DEFAULT_BLS_COST_PARAMS.Bls12381G1Add, 99)).toEqual({
      cpu: 7689n,
      mem: 0n,
    });
    expect(evaluateCost(DEFAULT_BLS_COST_PARAMS.Bls12381G1Add)).toEqual({ cpu: 7689n, mem: 0n });
  });

  it('uses the documented mainnet per-transaction limits', () => {
    expect(DEFAULT_TX_LIMITS).toEqual({
      txMaxInstructions: 400_000_000,
      txMemoryLimit: 41_943_040,
    });
  });

  it('maps the env.json crypto module import codes to host function names', () => {
    expect(BLS_HOST_FUNCTION_IMPORTS['7']).toBe('bls12_381_g1_msm');
    expect(BLS_HOST_FUNCTION_IMPORTS['g']).toBe('bls12_381_multi_pairing_check');
    expect(BLS_HOST_FUNCTION_IMPORTS['9']).toBe('bls12_381_hash_to_g1');
    expect(Object.keys(BLS_HOST_FUNCTION_IMPORTS)).toHaveLength(20);
  });
});

describe('hostCallCost', () => {
  it('charges a G1 MSM like the host: decode + checks per point, scalars, MSM, encode', () => {
    const k = 3n;
    const perPoint = 2n * 985n + 1934n + 730510n;
    const expected =
      k * perPoint + k * 1994n + 2347584n + ((94135478n * k) >> 7n) + 92642n + 2n * 661n;
    expect(hostCallCost('bls12_381_g1_msm', { size: 3 }).cpu).toBe(expected);
  });

  it('charges a multi-pairing check for both point vectors and the pairing', () => {
    const n = 4n;
    const g1 = 2n * 985n + 1934n + 730510n;
    const g2 = 4n * 985n + 5921n + 1057822n;
    const expected = n * g1 + n * g2 + 10558948n + ((632860943n * n) >> 7n);
    expect(hostCallCost('bls12_381_multi_pairing_check', { size: 4 }).cpu).toBe(expected);
    expect(hostCallCost('bls12_381_multi_pairing_check', { size: 4 }).mem).toBe(
      2204n + ((9340474n * n) >> 7n),
    );
  });

  it('charges hash_to_curve by message bytes plus DST passes', () => {
    const g1 = hostCallCost('bls12_381_hash_to_g1', { msgBytes: 32, dstBytes: 43 });
    expect(g1.cpu).toBe(2638451n + ((6803n * (32n + 5n * 43n)) >> 7n) + 2n * 661n);
    const g2 = hostCallCost('bls12_381_hash_to_g2', { msgBytes: 32, dstBytes: 43 });
    expect(g2.cpu).toBe(6315452n + ((7232n * (32n + 9n * 43n)) >> 7n) + 4n * 661n);
  });

  it('applies documented defaults for omitted hash and exponent sizes', () => {
    expect(hostCallCost('bls12_381_hash_to_g1', {})).toEqual(
      hostCallCost('bls12_381_hash_to_g1', { msgBytes: 32, dstBytes: 43 }),
    );
    expect(hostCallCost('bls12_381_fr_pow', {})).toEqual(
      hostCallCost('bls12_381_fr_pow', { exponentBits: 64 }),
    );
  });

  it('prices every modelled host function and rejects unknown ones', () => {
    for (const name of Object.values(BLS_HOST_FUNCTION_IMPORTS)) {
      expect(
        hostCallCost(name, { size: 2, msgBytes: 8, dstBytes: 8, exponentBits: 64 }).cpu > 0n,
        name,
      ).toBe(true);
    }
    expect(() => hostCallCost('bls12_381_unknown', {})).toThrow(/unknown/i);
    expect(() => hostCallCost('bls12_381_multi_pairing_check', { size: 0 })).toThrow(/at least 1/);
  });
});

describe('SorobanBlsBudgetEstimator', () => {
  it('fits a Groth16 verifier with a few public inputs inside the limits', () => {
    const estimate = estimateBlsBudget(groth16Workload(3));
    expect(estimate.diagnostics).toEqual([]);
    expect(estimate.fits).toBe(true);
    expect(estimate.cpu.lower).toBeLessThan(estimate.cpu.upper);
    expect(estimate.cpu.lower).toBeGreaterThan(30_000_000n);
    expect(estimate.calls.map((call) => call.hostFunction)).toEqual([
      'bls12_381_g1_add',
      'bls12_381_g1_msm',
      'bls12_381_multi_pairing_check',
    ]);
    expect(estimate.calls[1]?.size).toBe(3);
    expect(estimate.calls[2]?.size).toBe(4);
    expect(estimate.cpuUtilizationBps).toBeGreaterThan(0);
  });

  it('prices a threshold BLS aggregate signature check', () => {
    const estimate = estimateBlsBudget(thresholdBlsWorkload(5));
    expect(estimate.calls.map((call) => call.hostFunction)).toEqual([
      'bls12_381_g1_add',
      'bls12_381_hash_to_g2',
      'bls12_381_multi_pairing_check',
    ]);
    expect(estimate.calls[0]?.count).toBe(4);
    expect(estimate.fits).toBe(true);
  });

  it('flags circuits that exceed the CPU limit and recommends batching pairings', () => {
    const estimate = estimateBlsBudget({ pairings: [40, 40, 40] });
    expect(rules(estimate.diagnostics)).toContain(BLS_BUDGET_CPU_OVER_LIMIT_RULE);
    expect(estimate.fits).toBe(false);
    expect(estimate.recommendations.join('\n')).toMatch(/single multi_pairing_check/);
  });

  it('warns when only the upper envelope crosses the limit', () => {
    const lower = estimateBlsBudget(groth16Workload(3)).cpu.lower;
    const tight = new SorobanBlsBudgetEstimator({
      limits: { txMaxInstructions: Number(lower) + 1 },
    }).estimate(groth16Workload(3));
    expect(rules(tight.diagnostics)).toEqual([BLS_BUDGET_CPU_NEAR_LIMIT_RULE]);
    expect(tight.fits).toBe(true);
  });

  it('honours the 100M-instruction ceiling when configured', () => {
    const estimate = new SorobanBlsBudgetEstimator({
      limits: { txMaxInstructions: 100_000_000 },
    }).estimate(groth16Workload(60));
    expect(rules(estimate.diagnostics)).toContain(BLS_BUDGET_CPU_OVER_LIMIT_RULE);
    expect(estimate.recommendations.join('\n')).toMatch(/public inputs/);
  });

  it('flags memory over the limit', () => {
    const estimate = new SorobanBlsBudgetEstimator({ limits: { txMemoryLimit: 1000 } }).estimate({
      g1Msm: [64],
    });
    expect(rules(estimate.diagnostics)).toContain(BLS_BUDGET_MEM_OVER_LIMIT_RULE);
  });

  it('suggests MSM over repeated scalar multiplications', () => {
    const estimate = estimateBlsBudget({ g1Mul: 6, g2Mul: 6 });
    expect(estimate.recommendations.join('\n')).toMatch(/bls12_381_g1_msm/);
    expect(estimate.recommendations.join('\n')).toMatch(/bls12_381_g2_msm/);
  });

  it('accepts cost parameter overrides for future protocol upgrades', () => {
    const base = estimateBlsBudget({ g1Msm: [10] });
    const cheaper = new SorobanBlsBudgetEstimator({
      costParams: { Bls12381G1Msm: { cpuLin: 0 } },
    }).estimate({ g1Msm: [10] });
    expect(cheaper.cpu.lower).toBe(base.cpu.lower - ((94135478n * 10n) >> 7n));
    expect(() => new SorobanBlsBudgetEstimator({ overheadMarginBps: -1 })).toThrow(/margin/);
    expect(
      () => new SorobanBlsBudgetEstimator({ costParams: { Bls12381G1Msm: { cpuLin: -5 } } }),
    ).toThrow(/non-negative/);
    expect(
      () => new SorobanBlsBudgetEstimator({ costParams: { NotACostType: { cpuLin: 1 } } as never }),
    ).toThrow(/unknown cost type/i);
  });

  it('prices every workload field', () => {
    const estimate = estimateBlsBudget({
      g1Add: 1,
      g1Mul: 1,
      g1Msm: [2],
      g2Add: 1,
      g2Mul: 1,
      g2Msm: [2],
      pairings: [2],
      mapFpToG1: 1,
      mapFp2ToG2: 1,
      hashToG1: [{ msgBytes: 32, dstBytes: 16 }],
      hashToG2: [{ msgBytes: 32, dstBytes: 16 }],
      g1SubgroupChecks: 1,
      g2SubgroupChecks: 1,
      g1OnCurveChecks: 1,
      g2OnCurveChecks: 1,
      frAdd: 1,
      frSub: 1,
      frMul: 1,
      frInv: 1,
      frPow: [64],
    });
    expect(estimate.calls).toHaveLength(20);
    expect(estimate.fits).toBe(true);
  });

  it('handles empty and minimal workloads', () => {
    expect(groth16Workload(0)).toEqual({ g1Add: 1, pairings: [4] });
    expect(thresholdBlsWorkload(1)).toEqual({
      hashToG2: [{ msgBytes: 32, dstBytes: 43 }],
      pairings: [2],
    });
    const empty = estimateBlsBudget({ g1Add: 0 });
    expect(empty.calls).toEqual([]);
    expect(empty.cpu).toEqual({ lower: 0n, upper: 0n });
    expect(
      new SorobanBlsBudgetEstimator({ costParams: { Bls12381G1Add: undefined } }).params
        .Bls12381G1Add,
    ).toEqual(DEFAULT_BLS_COST_PARAMS.Bls12381G1Add);
  });

  it('rejects non-positive transaction limits', () => {
    expect(() => new SorobanBlsBudgetEstimator({ limits: { txMaxInstructions: 0 } })).toThrow(
      /limits/,
    );
  });

  it('rejects invalid workload sizes', () => {
    expect(() => estimateBlsBudget({ g1Msm: [-1] })).toThrow(/non-negative integer/);
    expect(() => estimateBlsBudget({ g1Add: 1.5 })).toThrow(/non-negative integer/);
    expect(() => groth16Workload(-1)).toThrow(/public inputs/);
    expect(() => thresholdBlsWorkload(0)).toThrow(/signer/);
  });
});

describe('WASM import scanning', () => {
  it('detects bls12_381 host imports from module "c" and ignores the rest', () => {
    const wasm = wasmWithImports([
      ['c', '7'],
      ['c', 'g'],
      ['c', '3'], // verify_sig_ecdsa_secp256r1, not BLS
      ['x', '7'], // a different module
    ]);
    expect(scanWasmBlsImports(wasm)).toEqual([
      { module: 'c', field: '7', hostFunction: 'bls12_381_g1_msm' },
      { module: 'c', field: 'g', hostFunction: 'bls12_381_multi_pairing_check' },
    ]);
  });

  it('skips table, memory and global imports', () => {
    const table = [1, 0x65, 1, 0x74, 0x01, 0x70, 0x01, 0x01, 0x02]; // "e"."t" table funcref {1,2}
    const memory = [1, 0x65, 1, 0x6d, 0x02, 0x00, 0x01]; // "e"."m" memory {1}
    const global = [1, 0x65, 1, 0x67, 0x03, 0x7f, 0x00]; // "e"."g" global i32 const
    const wasm = wasmWithImports([['c', 'd']], [table, memory, global]);
    expect(scanWasmBlsImports(wasm)).toEqual([
      { module: 'c', field: 'd', hostFunction: 'bls12_381_g2_msm' },
    ]);
    // An unknown import kind is malformed.
    const bad = wasmWithImports([], [[1, 0x65, 1, 0x7a, 0x09]]);
    expect(() => scanWasmBlsImports(bad)).toThrow(/WASM/);
  });

  it('reports BLS functions a contract imports in the estimate', () => {
    const wasm = wasmWithImports([
      ['c', '7'],
      ['c', 'g'],
    ]);
    const estimate = new SorobanBlsBudgetEstimator().estimate(groth16Workload(2), wasm);
    expect(estimate.wasmImports?.map((entry) => entry.hostFunction)).toEqual([
      'bls12_381_g1_msm',
      'bls12_381_multi_pairing_check',
    ]);
  });

  it('notes imported BLS functions the workload does not price', () => {
    const wasm = wasmWithImports([['c', 'd']]);
    const estimate = new SorobanBlsBudgetEstimator().estimate({ g1Msm: [1] }, wasm);
    expect(estimate.recommendations.join('\n')).toMatch(/bls12_381_g2_msm/);
  });

  it('rejects bytes that are not a WASM module', () => {
    expect(() => scanWasmBlsImports(Buffer.from('not wasm at all'))).toThrow(/WASM/);
    expect(() =>
      scanWasmBlsImports(
        Buffer.from([0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, 0x02, 0x05, 0x01]),
      ),
    ).toThrow(/WASM/);
  });

  it('rejects a truncated import entry and an overlong LEB128 count', () => {
    const header = [0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];
    // Import entry "c"."d" that ends before its kind byte.
    expect(() =>
      scanWasmBlsImports(Buffer.from([...header, 0x02, 0x05, 0x01, 0x01, 0x63, 0x01, 0x64])),
    ).toThrow(/unexpected end/);
    // Name length 5 inside a section only 3 bytes long.
    expect(() =>
      scanWasmBlsImports(Buffer.from([...header, 0x02, 0x03, 0x01, 0x05, 0x63])),
    ).toThrow(/WASM/);
    // A count encoded in six LEB128 bytes.
    expect(() =>
      scanWasmBlsImports(Buffer.from([...header, 0x02, 0x06, 0x80, 0x80, 0x80, 0x80, 0x80, 0x01])),
    ).toThrow(/WASM/);
  });

  it('returns no imports for a module without an import section', () => {
    expect(
      scanWasmBlsImports(Buffer.from([0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00])),
    ).toEqual([]);
  });
});

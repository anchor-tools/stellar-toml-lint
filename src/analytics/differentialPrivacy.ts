import { randomBytes } from 'node:crypto';

export type NoiseMechanism = 'laplace' | 'gaussian';

export interface DifferentialPrivacyOptions {
  /** Total privacy budget epsilon (> 0). */
  epsilon: number;
  /** Total failure probability delta in (0, 1) for Gaussian queries (default: 1e-5). */
  delta?: number;
  /** Optional deterministic PRNG seed for reproducible tests. Defaults to CSPRNG (`crypto.randomBytes`). */
  seed?: number;
}

export interface QueryBudgetEntry {
  label: string;
  mechanism: NoiseMechanism;
  epsilon: number;
  delta: number;
  sensitivity: number;
  scale: number;
}

export interface PrivacyBudgetStatus {
  totalEpsilon: number;
  consumedEpsilon: number;
  remainingEpsilon: number;
  totalDelta: number;
  consumedDelta: number;
  remainingDelta: number;
  exhausted: boolean;
  queriesExecuted: number;
}

export interface PrivateQueryResult<T> {
  value: T;
  mechanism: NoiseMechanism;
  epsilonSpent: number;
  deltaSpent: number;
  sensitivity: number;
  noiseScale: number;
  clampingBounds?: [number, number];
  budgetRemaining: {
    epsilon: number;
    delta: number;
  };
}

export interface AnchorTelemetryRecord {
  /** Stripped before aggregation — never emitted in output. */
  domain?: string;
  /** Stripped before aggregation — never emitted in output. */
  organization?: string;
  /** Stripped before aggregation — never emitted in output. */
  orgName?: string;
  /** Stripped before aggregation — never emitted in output. */
  signingKey?: string;
  /** Stripped before aggregation — never emitted in output. */
  publicKey?: string;
  /** Stripped before aggregation — never emitted in output. */
  email?: string;
  /** Stripped before aggregation — never emitted in output. */
  issuer?: string;
  /** Readiness score clamped to [0, 100]. */
  readinessScore?: number;
  /** Alias for readinessScore, clamped to [0, 100]. */
  score?: number;
  /** Whether the anchor passed linting (contributes 0 or 1). */
  passed?: boolean;
  /** Optional categorical label (e.g. SEP support tier or status bucket). */
  category?: string;
  [key: string]: unknown;
}

export interface BatchAggregationOptions {
  /** Score clamping range [min, max] (default: [0, 100]). */
  scoreBounds?: [number, number];
  /** Optional fixed category bins for histogram query. */
  categories?: string[];
  /** Custom epsilon split; defaults to equal split across executed queries. */
  epsilonAllocation?: {
    count?: number;
    passCount?: number;
    meanScore?: number;
    histogram?: number;
  };
}

export interface PrivateEcosystemReport {
  aggregates: {
    noisyAnchorCount: number;
    noisyPassCount: number;
    noisyMeanReadinessScore: number;
    noisyCategoryHistogram?: Record<string, number>;
  };
  metadata: {
    privacyGuarantee: string;
    totalEpsilonBudget: number;
    consumedEpsilon: number;
    totalDeltaBudget: number;
    consumedDelta: number;
    randomnessSource: 'csprng' | 'seeded-prng';
    clampingBounds: {
      countContribution: [number, number];
      readinessScore: [number, number];
    };
    sensitivityAssumptions: {
      countL1: number;
      passCountL1: number;
      boundedSumL2: number;
      histogramL1: number;
    };
    queries: QueryBudgetEntry[];
  };
}

export class PrivacyBudgetExhaustedError extends Error {
  readonly requestedEpsilon: number;
  readonly remainingEpsilon: number;
  readonly requestedDelta: number;
  readonly remainingDelta: number;

  constructor(
    requestedEpsilon: number,
    remainingEpsilon: number,
    requestedDelta: number,
    remainingDelta: number,
  ) {
    super(
      `Privacy budget exhausted: requested (ε=${requestedEpsilon}, δ=${requestedDelta}) exceeds remaining (ε=${remainingEpsilon}, δ=${remainingDelta})`,
    );
    this.name = 'PrivacyBudgetExhaustedError';
    this.requestedEpsilon = requestedEpsilon;
    this.remainingEpsilon = remainingEpsilon;
    this.requestedDelta = requestedDelta;
    this.remainingDelta = remainingDelta;
  }
}

type UniformSampler = () => number;

/**
 * Cryptographically secure uniform float in (0, 1) using `crypto.randomBytes`.
 * Uses 53 bits of entropy mapped to IEEE-754 double precision.
 */
function csprngUniform(): number {
  // Draw 7 bytes (56 bits), mask to 53 bits, add 0.5 to stay strictly in (0, 1)
  const buf = randomBytes(7);
  const hi = (buf[0]! & 0x1f) * 0x100000000 + buf.readUInt32BE(1); // 37 bits
  const lo = buf.readUInt16BE(5); // 16 bits
  const int53 = hi * 0x10000 + lo;
  return (int53 + 0.5) / 0x20000000000000;
}

/**
 * Deterministic Mulberry32 PRNG returning floats strictly in (0, 1).
 * Used ONLY when an explicit test seed is injected.
 */
function createSeededUniform(seed: number): UniformSampler {
  let state = seed >>> 0;
  return () => {
    state = (state + 0x6d2b79f5) >>> 0;
    let t = Math.imul(state ^ (state >>> 15), 1 | state);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    const uint32 = (t ^ (t >>> 14)) >>> 0;
    return (uint32 + 0.5) / 0x100000000;
  };
}

export function clampValue(value: number, min: number, max: number): number {
  if (!Number.isFinite(value)) return min;
  if (value < min) return min;
  if (value > max) return max;
  return value;
}

function validatePositive(name: string, value: number): void {
  if (!Number.isFinite(value) || value <= 0) {
    throw new RangeError(`${name} must be a finite positive number, received ${value}`);
  }
}

function validateDelta(delta: number): void {
  if (!Number.isFinite(delta) || delta <= 0 || delta >= 1) {
    throw new RangeError(`delta must be in (0, 1), received ${delta}`);
  }
}

const EPSILON_TOLERANCE = 1e-12;

export class DifferentialPrivacyAggregator {
  private readonly totalEpsilon: number;
  private readonly totalDelta: number;
  private consumedEpsilon = 0;
  private consumedDelta = 0;
  private readonly queryLog: QueryBudgetEntry[] = [];
  private readonly uniform: UniformSampler;
  private readonly randomnessSource: 'csprng' | 'seeded-prng';

  constructor(options: DifferentialPrivacyOptions) {
    validatePositive('epsilon', options.epsilon);
    const delta = options.delta ?? 1e-5;
    validateDelta(delta);

    this.totalEpsilon = options.epsilon;
    this.totalDelta = delta;

    if (options.seed !== undefined) {
      this.uniform = createSeededUniform(options.seed);
      this.randomnessSource = 'seeded-prng';
    } else {
      this.uniform = csprngUniform;
      this.randomnessSource = 'csprng';
    }
  }

  getBudgetStatus(): PrivacyBudgetStatus {
    const remainingEpsilon = Math.max(0, this.totalEpsilon - this.consumedEpsilon);
    const remainingDelta = Math.max(0, this.totalDelta - this.consumedDelta);
    return {
      totalEpsilon: this.totalEpsilon,
      consumedEpsilon: this.consumedEpsilon,
      remainingEpsilon,
      totalDelta: this.totalDelta,
      consumedDelta: this.consumedDelta,
      remainingDelta,
      exhausted: remainingEpsilon <= EPSILON_TOLERANCE,
      queriesExecuted: this.queryLog.length,
    };
  }

  getQueryLog(): readonly QueryBudgetEntry[] {
    return [...this.queryLog];
  }

  private consumeBudget(
    label: string,
    mechanism: NoiseMechanism,
    epsilon: number,
    delta: number,
    sensitivity: number,
    scale: number,
  ): void {
    validatePositive('query epsilon', epsilon);
    validatePositive('sensitivity', sensitivity);
    if (delta < 0 || delta >= 1 || !Number.isFinite(delta)) {
      throw new RangeError(`query delta must be in [0, 1), received ${delta}`);
    }

    const remainingEpsilon = this.totalEpsilon - this.consumedEpsilon;
    const remainingDelta = this.totalDelta - this.consumedDelta;

    if (
      epsilon > remainingEpsilon + EPSILON_TOLERANCE ||
      delta > remainingDelta + EPSILON_TOLERANCE
    ) {
      throw new PrivacyBudgetExhaustedError(
        epsilon,
        Math.max(0, remainingEpsilon),
        delta,
        Math.max(0, remainingDelta),
      );
    }

    this.consumedEpsilon += epsilon;
    this.consumedDelta += delta;
    this.queryLog.push({ label, mechanism, epsilon, delta, sensitivity, scale });
  }

  /**
   * Sample Laplace(0, b) using inverse CDF: -sign(u) * b * ln(1 - 2|u|), u in (-0.5, 0.5).
   */
  sampleLaplace(scale: number): number {
    validatePositive('Laplace scale', scale);
    const u = this.uniform() - 0.5;
    const sign = u < 0 ? -1 : 1;
    return -sign * scale * Math.log(1 - 2 * Math.abs(u));
  }

  /**
   * Sample Normal(0, sigma^2) via Box-Muller transform.
   */
  sampleGaussian(sigma: number): number {
    validatePositive('Gaussian sigma', sigma);
    const u1 = this.uniform();
    const u2 = this.uniform();
    const z0 = Math.sqrt(-2 * Math.log(u1)) * Math.cos(2 * Math.PI * u2);
    return z0 * sigma;
  }

  /**
   * Calibrated Laplace mechanism for L1 count queries (per-anchor contribution clamped to {0, 1}).
   */
  noisyCount(
    contributions: readonly (boolean | number)[],
    epsilon: number,
    label = 'count',
  ): PrivateQueryResult<number> {
    const sensitivity = 1;
    const scale = sensitivity / epsilon;
    this.consumeBudget(label, 'laplace', epsilon, 0, sensitivity, scale);

    let trueCount = 0;
    for (const item of contributions) {
      const numeric = typeof item === 'boolean' ? (item ? 1 : 0) : item;
      trueCount += clampValue(numeric, 0, 1);
    }

    const noisy = trueCount + this.sampleLaplace(scale);
    const status = this.getBudgetStatus();
    return {
      value: noisy,
      mechanism: 'laplace',
      epsilonSpent: epsilon,
      deltaSpent: 0,
      sensitivity,
      noiseScale: scale,
      clampingBounds: [0, 1],
      budgetRemaining: { epsilon: status.remainingEpsilon, delta: status.remainingDelta },
    };
  }

  /**
   * Calibrated Laplace mechanism for disjoint histogram bins (L1 sensitivity = 1).
   */
  noisyHistogram(
    categories: readonly string[],
    bins: readonly string[],
    epsilon: number,
    label = 'histogram',
  ): PrivateQueryResult<Record<string, number>> {
    const sensitivity = 1;
    const scale = sensitivity / epsilon;
    this.consumeBudget(label, 'laplace', epsilon, 0, sensitivity, scale);

    const counts: Record<string, number> = {};
    for (const bin of bins) {
      counts[bin] = 0;
    }
    for (const cat of categories) {
      if (Object.prototype.hasOwnProperty.call(counts, cat)) {
        counts[cat]! += 1;
      }
    }

    const noisy: Record<string, number> = {};
    for (const bin of bins) {
      noisy[bin] = counts[bin]! + this.sampleLaplace(scale);
    }

    const status = this.getBudgetStatus();
    return {
      value: noisy,
      mechanism: 'laplace',
      epsilonSpent: epsilon,
      deltaSpent: 0,
      sensitivity,
      noiseScale: scale,
      clampingBounds: [0, 1],
      budgetRemaining: { epsilon: status.remainingEpsilon, delta: status.remainingDelta },
    };
  }

  /**
   * Calibrated Gaussian mechanism for L2 bounded-sum queries.
   * Sigma = (sensitivity * sqrt(2 * ln(1.25 / delta))) / epsilon.
   */
  noisyBoundedSum(
    values: readonly number[],
    bounds: [number, number],
    epsilon: number,
    delta?: number,
    label = 'bounded-sum',
  ): PrivateQueryResult<number> {
    const [min, max] = bounds;
    if (!Number.isFinite(min) || !Number.isFinite(max) || max <= min) {
      throw new RangeError(`Invalid clamping bounds [${min}, ${max}]`);
    }
    const queryDelta = delta ?? Math.min(this.totalDelta - this.consumedDelta, this.totalDelta);
    validateDelta(queryDelta);

    const sensitivity = Math.max(Math.abs(min), Math.abs(max));
    const sigma = (sensitivity * Math.sqrt(2 * Math.log(1.25 / queryDelta))) / epsilon;
    this.consumeBudget(label, 'gaussian', epsilon, queryDelta, sensitivity, sigma);

    let clampedSum = 0;
    for (const v of values) {
      clampedSum += clampValue(v, min, max);
    }

    const noisy = clampedSum + this.sampleGaussian(sigma);
    const status = this.getBudgetStatus();
    return {
      value: noisy,
      mechanism: 'gaussian',
      epsilonSpent: epsilon,
      deltaSpent: queryDelta,
      sensitivity,
      noiseScale: sigma,
      clampingBounds: [min, max],
      budgetRemaining: { epsilon: status.remainingEpsilon, delta: status.remainingDelta },
    };
  }

  /**
   * Calibrated Gaussian mean readiness-score query over clamped values in [min, max].
   * Divides the noisy bounded sum by max(1, count) and clamps the final estimate to [min, max].
   */
  noisyMean(
    values: readonly number[],
    bounds: [number, number] = [0, 100],
    epsilon: number,
    delta?: number,
    label = 'mean-score',
  ): PrivateQueryResult<number> {
    const sumResult = this.noisyBoundedSum(values, bounds, epsilon, delta, label);
    const denom = Math.max(1, values.length);
    const mean = clampValue(sumResult.value / denom, bounds[0], bounds[1]);
    return {
      ...sumResult,
      value: mean,
    };
  }

  /**
   * Aggregate a batch of raw anchor telemetry records into an anonymized
   * differentially private report with all PII / identifiers stripped.
   */
  aggregateBatch(
    records: readonly AnchorTelemetryRecord[],
    options: BatchAggregationOptions = {},
  ): PrivateEcosystemReport {
    const scoreBounds: [number, number] = options.scoreBounds ?? [0, 100];
    const hasHistogram = Array.isArray(options.categories) && options.categories.length > 0;
    const queryCount = hasHistogram ? 4 : 3;

    const remainingEps = this.totalEpsilon - this.consumedEpsilon;
    const defaultSlice = remainingEps / queryCount;

    const epsCount = options.epsilonAllocation?.count ?? defaultSlice;
    const epsPass = options.epsilonAllocation?.passCount ?? defaultSlice;
    const epsMean = options.epsilonAllocation?.meanScore ?? defaultSlice;
    const epsHist = options.epsilonAllocation?.histogram ?? defaultSlice;

    // Extract only numeric/boolean/categorical signals — strip all domain/org/key identifiers
    const presence = records.map(() => 1);
    const passes = records.map((r) => Boolean(r.passed));
    const scores = records.map((r) => {
      const raw = typeof r.readinessScore === 'number' ? r.readinessScore : r.score;
      return typeof raw === 'number' ? raw : scoreBounds[0];
    });

    const countRes = this.noisyCount(presence, epsCount, 'anchor-count');
    const passRes = this.noisyCount(passes, epsPass, 'pass-count');
    const meanRes = this.noisyMean(scores, scoreBounds, epsMean, undefined, 'mean-readiness-score');

    let histogramRes: PrivateQueryResult<Record<string, number>> | undefined;
    if (hasHistogram) {
      const cats = records
        .map((r) => (typeof r.category === 'string' ? r.category : ''))
        .filter((c) => c.length > 0);
      histogramRes = this.noisyHistogram(cats, options.categories!, epsHist, 'category-histogram');
    }

    const status = this.getBudgetStatus();

    return {
      aggregates: {
        noisyAnchorCount: Math.max(0, Math.round(countRes.value * 100) / 100),
        noisyPassCount: Math.max(0, Math.round(passRes.value * 100) / 100),
        noisyMeanReadinessScore: Math.round(meanRes.value * 100) / 100,
        ...(histogramRes ? { noisyCategoryHistogram: histogramRes.value } : {}),
      },
      metadata: {
        privacyGuarantee: `(${status.consumedEpsilon.toFixed(4)}, ${status.consumedDelta.toExponential(2)})-DP`,
        totalEpsilonBudget: status.totalEpsilon,
        consumedEpsilon: status.consumedEpsilon,
        totalDeltaBudget: status.totalDelta,
        consumedDelta: status.consumedDelta,
        randomnessSource: this.randomnessSource,
        clampingBounds: {
          countContribution: [0, 1],
          readinessScore: scoreBounds,
        },
        sensitivityAssumptions: {
          countL1: 1,
          passCountL1: 1,
          boundedSumL2: Math.max(Math.abs(scoreBounds[0]), Math.abs(scoreBounds[1])),
          histogramL1: 1,
        },
        queries: [...this.queryLog],
      },
    };
  }
}

export function formatPrivateReportText(report: PrivateEcosystemReport): string {
  const lines: string[] = [
    'Differential Privacy Ecosystem Telemetry Report',
    '===============================================',
    `Privacy Guarantee : ${report.metadata.privacyGuarantee}`,
    `Randomness Source : ${report.metadata.randomnessSource}`,
    `Budget Consumed   : ε=${report.metadata.consumedEpsilon.toFixed(4)}/${report.metadata.totalEpsilonBudget}, δ=${report.metadata.consumedDelta.toExponential(2)}/${report.metadata.totalDeltaBudget.toExponential(2)}`,
    '',
    'Anonymized Aggregates:',
    `  Noisy Anchor Count         : ${report.aggregates.noisyAnchorCount}`,
    `  Noisy Pass Count           : ${report.aggregates.noisyPassCount}`,
    `  Noisy Mean Readiness Score : ${report.aggregates.noisyMeanReadinessScore}`,
  ];

  if (report.aggregates.noisyCategoryHistogram) {
    lines.push('  Noisy Category Histogram   :');
    for (const [k, v] of Object.entries(report.aggregates.noisyCategoryHistogram)) {
      lines.push(`    - ${k}: ${v.toFixed(2)}`);
    }
  }

  return `${lines.join('\n')}\n`;
}

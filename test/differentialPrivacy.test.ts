import { describe, expect, it } from 'vitest';
import {
  DifferentialPrivacyAggregator,
  PrivacyBudgetExhaustedError,
  clampValue,
  formatPrivateReportText,
  type AnchorTelemetryRecord,
} from '../src/analytics/differentialPrivacy.js';

describe('DifferentialPrivacyAggregator', () => {
  it('validates constructor parameters and clamping bounds', () => {
    expect(() => new DifferentialPrivacyAggregator({ epsilon: 0 })).toThrow(RangeError);
    expect(() => new DifferentialPrivacyAggregator({ epsilon: -1 })).toThrow(RangeError);
    expect(() => new DifferentialPrivacyAggregator({ epsilon: 1, delta: 0 })).toThrow(RangeError);
    expect(() => new DifferentialPrivacyAggregator({ epsilon: 1, delta: 1 })).toThrow(RangeError);

    expect(clampValue(150, 0, 100)).toBe(100);
    expect(clampValue(-20, 0, 100)).toBe(0);
    expect(clampValue(42, 0, 100)).toBe(42);
    expect(clampValue(Number.NaN, 0, 100)).toBe(0);

    const dp = new DifferentialPrivacyAggregator({ epsilon: 1, seed: 7 });
    expect(() => dp.noisyBoundedSum([10], [100, 50], 0.5)).toThrow(RangeError);
    expect(() => dp.sampleLaplace(0)).toThrow(RangeError);
    expect(() => dp.sampleGaussian(-2)).toThrow(RangeError);
  });

  it('enforces strict privacy-budget accounting and halts on exhaustion', () => {
    const dp = new DifferentialPrivacyAggregator({ epsilon: 1.0, delta: 1e-5, seed: 42 });

    const r1 = dp.noisyCount([true, false, true], 0.4, 'q1');
    expect(r1.mechanism).toBe('laplace');
    expect(r1.epsilonSpent).toBeCloseTo(0.4, 10);
    expect(r1.budgetRemaining.epsilon).toBeCloseTo(0.6, 10);

    const r2 = dp.noisyMean([80, 90, 100], [0, 100], 0.6, 1e-5, 'q2');
    expect(r2.mechanism).toBe('gaussian');
    expect(r2.epsilonSpent).toBeCloseTo(0.6, 10);
    expect(r2.deltaSpent).toBeCloseTo(1e-5, 12);

    const status = dp.getBudgetStatus();
    expect(status.exhausted).toBe(true);
    expect(status.queriesExecuted).toBe(2);
    expect(dp.getQueryLog()).toHaveLength(2);

    expect(() => dp.noisyCount([true], 0.1, 'q3')).toThrow(PrivacyBudgetExhaustedError);
  });

  it('clamps per-anchor contributions before noise addition', () => {
    // Compare extreme out-of-range inputs vs already-clamped inputs with identical seed
    const dpExtreme = new DifferentialPrivacyAggregator({ epsilon: 2.0, seed: 12345 });
    const dpClamped = new DifferentialPrivacyAggregator({ epsilon: 2.0, seed: 12345 });

    const extremeCount = dpExtreme.noisyCount([999999, -500, 1], 1.0);
    const clampedCount = dpClamped.noisyCount([1, 0, 1], 1.0);
    expect(extremeCount.value).toBeCloseTo(clampedCount.value, 10);

    const extremeSum = dpExtreme.noisyBoundedSum([5000, -1000, 50], [0, 100], 1.0);
    const clampedSum = dpClamped.noisyBoundedSum([100, 0, 50], [0, 100], 1.0);
    expect(extremeSum.value).toBeCloseTo(clampedSum.value, 10);
  });

  it('produces statistically accurate Laplace and Gaussian distributions under seeded PRNG', () => {
    const dp = new DifferentialPrivacyAggregator({ epsilon: 100, seed: 999 });
    const n = 4000;

    // Laplace(0, b=2) -> mean ~ 0, variance ~ 2*b^2 = 8
    const b = 2;
    let lapSum = 0;
    let lapSq = 0;
    for (let i = 0; i < n; i++) {
      const s = dp.sampleLaplace(b);
      lapSum += s;
      lapSq += s * s;
    }
    const lapMean = lapSum / n;
    const lapVar = lapSq / n - lapMean * lapMean;
    expect(Math.abs(lapMean)).toBeLessThan(0.2);
    expect(lapVar).toBeGreaterThan(6.5);
    expect(lapVar).toBeLessThan(9.5);

    // Gaussian(0, sigma=3) -> mean ~ 0, variance ~ 9
    const sigma = 3;
    let gSum = 0;
    let gSq = 0;
    for (let i = 0; i < n; i++) {
      const s = dp.sampleGaussian(sigma);
      gSum += s;
      gSq += s * s;
    }
    const gMean = gSum / n;
    const gVar = gSq / n - gMean * gMean;
    expect(Math.abs(gMean)).toBeLessThan(0.25);
    expect(gVar).toBeGreaterThan(7.5);
    expect(gVar).toBeLessThan(10.5);
  });

  it('strips all domain/organization/key PII from batch aggregates and documents metadata', () => {
    const records: AnchorTelemetryRecord[] = [
      {
        domain: 'secret-anchor-one.example',
        organization: 'Acme Financial Corp',
        signingKey: 'GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF',
        email: 'ops@secret-anchor-one.example',
        readinessScore: 95,
        passed: true,
        category: 'tier-1',
      },
      {
        domain: 'secret-anchor-two.example',
        orgName: 'Beta Remittance LLC',
        publicKey: 'GBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBQ7A',
        score: 70,
        passed: false,
        category: 'tier-2',
      },
    ];

    const dp = new DifferentialPrivacyAggregator({ epsilon: 1.0, delta: 1e-5, seed: 2026 });
    const report = dp.aggregateBatch(records, { categories: ['tier-1', 'tier-2'] });

    const serialized = JSON.stringify(report);
    expect(serialized).not.toContain('secret-anchor-one');
    expect(serialized).not.toContain('secret-anchor-two');
    expect(serialized).not.toContain('Acme Financial');
    expect(serialized).not.toContain('Beta Remittance');
    expect(serialized).not.toContain('GAAAA');
    expect(serialized).not.toContain('GBBBB');
    expect(serialized).not.toContain('ops@');

    expect(report.metadata.randomnessSource).toBe('seeded-prng');
    expect(report.metadata.consumedEpsilon).toBeCloseTo(1.0, 10);
    expect(report.metadata.sensitivityAssumptions.countL1).toBe(1);
    expect(report.metadata.sensitivityAssumptions.boundedSumL2).toBe(100);
    expect(report.aggregates.noisyCategoryHistogram).toHaveProperty('tier-1');
    expect(report.aggregates.noisyCategoryHistogram).toHaveProperty('tier-2');

    const text = formatPrivateReportText(report);
    expect(text).toContain('Differential Privacy Ecosystem Telemetry Report');
    expect(text).toContain('Noisy Category Histogram');
  });

  it('defaults to CSPRNG (crypto.randomBytes) when no seed is provided', () => {
    const dp = new DifferentialPrivacyAggregator({ epsilon: 1.0 });
    const report = dp.aggregateBatch([{ readinessScore: 80, passed: true }]);
    expect(report.metadata.randomnessSource).toBe('csprng');
    expect(Number.isFinite(report.aggregates.noisyAnchorCount)).toBe(true);
    expect(Number.isFinite(report.aggregates.noisyMeanReadinessScore)).toBe(true);
  });
});

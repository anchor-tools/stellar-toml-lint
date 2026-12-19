import { describe, expect, it } from 'vitest';
import {
  FeeBoundaryAnalyzer,
  exactToStroops,
  formatStroops,
  parseExactDecimal,
} from '../../src/index.js';

describe('exact stroop decimal helpers', () => {
  it('parses decimals and scientific notation without float rounding', () => {
    expect(exactToStroops(parseExactDecimal('0.0000001'))).toBe(1n);
    expect(exactToStroops(parseExactDecimal(1e-7))).toBe(1n);
    expect(exactToStroops(parseExactDecimal('1.5e2'))).toBe(1_500_000_000n);
    expect(exactToStroops(parseExactDecimal('1.25e1'))).toBe(125_000_000n);
    expect(exactToStroops(parseExactDecimal('-0.00'))).toBe(0n);
    expect(parseExactDecimal(1e-8).scale).toBe(8);
    expect(() => exactToStroops(parseExactDecimal('0.00000001'))).toThrow();
    expect(() => parseExactDecimal(NaN)).toThrow();
    expect(() => parseExactDecimal('')).toThrow();
    expect(() => parseExactDecimal(null)).toThrow();
    expect(() => parseExactDecimal('abc')).toThrow();
  });

  it('formats stroops back to canonical decimal strings', () => {
    expect(formatStroops(0n)).toBe('0');
    expect(formatStroops(1n)).toBe('0.0000001');
    expect(formatStroops(12_500_000n)).toBe('1.25');
    expect(formatStroops(-5_000_000n)).toBe('-0.5');
    expect(formatStroops(-10_000_000n)).toBe('-1');
  });
});

describe('FeeBoundaryAnalyzer', () => {
  const analyzer = new FeeBoundaryAnalyzer();

  it('passes valid SEP /info and stellar.toml fee schedules with zero floating-point artifacts', () => {
    const report = analyzer.analyze({
      deposit: {
        USDC: {
          enabled: true,
          min_amount: '10',
          max_amount: '10000',
          fee_fixed: '1',
          fee_percent: '0.5',
          fee_minimum: '1.5',
          display_decimals: 2,
        },
        DISABLED: {
          enabled: false,
          min_amount: '0',
        },
      },
      withdraw: {
        EURC: {
          min_amount: 5,
          max_amount: 5000,
          fee_fixed: 0.1,
          fee_percent: 0.2,
        },
      },
      CURRENCIES: [
        { code: 'USD', min_amount: '20', max_amount: '1000', fee_fixed: '0.5' },
        { min_amount: '10', max_amount: '100' },
        { code: 'NO_FEES' },
      ],
    });
    expect(report.ok).toBe(true);
    expect(report.assetsAudited).toBe(4);
    expect(report.findings).toEqual([]);
    expect(report.audits[0]?.netPayoutAtMinStroops).toBe('85000000');
  });

  it('detects negative net payouts and suggests exact break-even min_amount', () => {
    const report = analyzer.analyze({
      deposit: {
        USD: {
          min_amount: '5',
          max_amount: '1000',
          fee_fixed: '6',
          fee_percent: '1',
        },
      },
    });
    expect(report.ok).toBe(false);
    const finding = report.findings.find((f) => f.rule === 'fee-bounds/negative-net-payout');
    expect(finding?.severity).toBe('critical');
    expect(finding?.hint).toContain('6.0606062');
    // Verify break-even at 6.0606062 gives >= 1 stroop net payout
    const check = analyzer.analyze({
      min_amount: report.audits[0]!.breakEvenMinAmount!,
      max_amount: '1000',
      fee_fixed: '6',
      fee_percent: '1',
    });
    expect(check.ok).toBe(true);
    expect(BigInt(check.audits[0]!.netPayoutAtMinStroops!)).toBeGreaterThanOrEqual(1n);
  });

  it('detects zero net payout at min_amount and non-positive max_amount payout', () => {
    const report = analyzer.analyze({
      deposit: {
        USD: {
          min_amount: '5',
          max_amount: '5',
          fee_fixed: '5',
        },
      },
    });
    expect(report.ok).toBe(false);
    const rules = report.findings.map((f) => f.rule);
    expect(rules).toContain('fee-bounds/zero-net-payout');
    expect(rules).toContain('fee-bounds/inverted-bounds');
    expect(rules).toContain('fee-bounds/non-positive-max-payout');
    expect(report.audits[0]?.breakEvenMinAmount).toBe('5.0000001');
  });

  it('warns on effective-fee trap (>50% of min_amount) with exact recommended min_amount', () => {
    const report = analyzer.analyze({
      asset: 'USDC',
      min_amount: '10',
      max_amount: '1000',
      fee_fixed: '5',
      fee_percent: '10',
    });
    expect(report.ok).toBe(true); // warning only
    const trap = report.findings.find((f) => f.rule === 'fee-bounds/high-fee-ratio');
    expect(trap?.severity).toBe('warning');
    expect(report.audits[0]?.recommendedMinAmount).toBe('12.5');
    expect(trap?.hint).toContain('12.5');

    // fee_percent >= 50% has no finite <=50% recommendedMinAmount
    const extremePct = analyzer.analyze({
      min_amount: '100',
      max_amount: '1000',
      fee_fixed: '0',
      fee_percent: '60',
    });
    expect(extremePct.ok).toBe(true);
    expect(extremePct.audits[0]?.recommendedMinAmount).toBeNull();
    expect(extremePct.findings[0]?.rule).toBe('fee-bounds/high-fee-ratio');

    // Zero payout with >=50% fee_percent (covers recommendedMinAmount === null branch on zero & negative payout)
    const negExtreme = analyzer.analyze({
      min_amount: '1',
      max_amount: '1000',
      fee_fixed: '1',
      fee_percent: '60',
    });
    expect(negExtreme.findings.some((f) => f.rule === 'fee-bounds/negative-net-payout')).toBe(true);
    const zeroExtreme = analyzer.analyze({
      min_amount: '10',
      max_amount: '1000',
      fee_fixed: '4',
      fee_percent: '60',
    });
    expect(zeroExtreme.findings.some((f) => f.rule === 'fee-bounds/zero-net-payout')).toBe(true);
  });

  it('detects stroop underflow and display_decimals mismatches', () => {
    const underflow = analyzer.analyze({
      min_amount: '10',
      max_amount: '100',
      fee_fixed: '0.00000001',
      display_decimals: 2,
    });
    expect(underflow.ok).toBe(false);
    expect(underflow.findings.some((f) => f.rule === 'fee-bounds/stroop-underflow')).toBe(true);

    const mismatch = analyzer.analyze({
      min_amount: '10',
      max_amount: '100',
      fee_fixed: '0.005',
      display_decimals: 2,
    });
    expect(mismatch.ok).toBe(true);
    expect(mismatch.findings[0]?.rule).toBe('fee-bounds/display-decimals-mismatch');

    const badDecimals = analyzer.analyze({
      min_amount: '10',
      max_amount: '100',
      display_decimals: 9,
    });
    expect(badDecimals.ok).toBe(false);
    expect(badDecimals.findings[0]?.rule).toBe('fee-bounds/invalid-display-decimals');
  });

  it('rejects invalid inputs, missing schedules, negative fees, bad fee_percent, and non-positive bounds', () => {
    expect(analyzer.analyze(null).ok).toBe(false);
    expect(analyzer.analyze({}).ok).toBe(false);

    const bad = analyzer.analyze({
      deposit: {
        A: {
          min_amount: '0',
          max_amount: '-5',
          fee_fixed: '-1',
          fee_minimum: '-2',
          fee_percent: '100',
        },
        B: {
          max_amount: '100',
          fee_percent: 'not-a-num',
        },
        C: {
          min_amount: 'bad',
        },
      },
    });
    expect(bad.ok).toBe(false);
    const rules = bad.findings.map((f) => f.rule);
    expect(rules).toContain('fee-bounds/non-positive-bound');
    expect(rules).toContain('fee-bounds/negative-fee');
    expect(rules).toContain('fee-bounds/invalid-fee-percent');
    expect(rules).toContain('fee-bounds/missing-field');
    expect(rules).toContain('fee-bounds/invalid-decimal');
  });

  it('handles fee_minimum driving break-even and recommended thresholds', () => {
    const report = analyzer.analyze({
      min_amount: '2',
      max_amount: '100',
      fee_fixed: '0',
      fee_percent: '0',
      fee_minimum: '5',
    });
    expect(report.ok).toBe(false);
    expect(report.audits[0]?.breakEvenMinAmount).toBe('5.0000001');
    expect(report.audits[0]?.recommendedMinAmount).toBe('10');
  });
});

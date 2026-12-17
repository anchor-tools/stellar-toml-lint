import { describe, expect, it } from 'vitest';
import {
  EcosystemLeaderboardAggregator,
  assignTierBadge,
  computePercentile,
  type AnchorBatchInput,
} from '../../src/analytics/leaderboardAggregator.js';
import type { Diagnostic } from '../../src/types.js';

function diag(
  rule: string,
  severity: 'error' | 'warning' | 'info',
  category: Diagnostic['category'],
): Diagnostic {
  return { rule, severity, category, message: `violation ${rule}` };
}

describe('EcosystemLeaderboardAggregator', () => {
  it('assigns deterministic tier badges and computes percentiles', () => {
    expect(assignTierBadge(100)).toBe('Platinum');
    expect(assignTierBadge(95)).toBe('Platinum');
    expect(assignTierBadge(85)).toBe('Gold');
    expect(assignTierBadge(70)).toBe('Silver');
    expect(assignTierBadge(50)).toBe('Bronze');
    expect(assignTierBadge(49.99)).toBe('Needs Attention');

    expect(computePercentile([], 50)).toBe(0);
    expect(computePercentile([88], 90)).toBe(88);
    expect(computePercentile([10, 20, 30, 40, 50], 50)).toBe(30);
    expect(computePercentile([10, 20, 30, 40, 50], 25)).toBe(20);
    expect(computePercentile([10, 20, 30, 40, 50], 75)).toBe(40);
  });

  it('handles single-anchor cohorts and empty cohorts', () => {
    const aggregator = new EcosystemLeaderboardAggregator();

    const empty = aggregator.aggregate([], '2026-06-15T00:00:00.000Z');
    expect(empty.statistics.totalAnchors).toBe(0);
    expect(empty.entries).toEqual([]);

    const single = aggregator.aggregate([
      { domain: 'solo.example', result: { ok: true, diagnostics: [] } },
    ]);
    expect(single.statistics.totalAnchors).toBe(1);
    expect(single.entries[0]?.rank).toBe(1);
    expect(single.entries[0]?.overallScore).toBe(100);
    expect(single.entries[0]?.tier).toBe('Platinum');
    expect(single.entries[0]?.percentileRank).toBe(100);
  });

  it('breaks ties deterministically alphabetically by domain and aggregates top violations', () => {
    const inputs: AnchorBatchInput[] = [
      {
        domain: 'zebra.example',
        result: { ok: true, diagnostics: [] },
      },
      {
        domain: 'alpha.example',
        result: { ok: true, diagnostics: [] },
      },
      {
        domain: 'mid.example',
        result: {
          ok: false,
          diagnostics: [
            diag('security/tls-weak-cipher', 'error', 'security'),
            diag('documentation/org-url', 'warning', 'documentation'),
            diag('sep12/kyc-missing', 'info', 'sep12'),
          ],
        },
      },
      {
        domain: 'low.example',
        result: {
          ok: false,
          diagnostics: [
            diag('security/tls-weak-cipher', 'error', 'security'),
            diag('security/tls-version', 'error', 'security'),
            diag('horizon/account-missing', 'error', 'network'),
            diag('general/network-passphrase', 'error', 'general'),
            diag('general/version-invalid', 'error', 'general'),
          ],
        },
      },
    ];

    const aggregator = new EcosystemLeaderboardAggregator();
    const report = aggregator.aggregate(inputs, '2026-06-15T00:00:00.000Z');

    // Ties at 100 broken alphabetically: alpha.example before zebra.example
    expect(report.entries.map((e) => e.domain)).toEqual([
      'alpha.example',
      'zebra.example',
      'mid.example',
      'low.example',
    ]);
    expect(report.entries[0]?.rank).toBe(1);
    expect(report.entries[1]?.rank).toBe(2);

    // Top violation is security/tls-weak-cipher (count 2, affectedAnchors 2)
    expect(report.topViolations[0]).toEqual({
      rule: 'security/tls-weak-cipher',
      count: 2,
      affectedAnchors: 2,
    });

    // Renderers
    const md = aggregator.renderMarkdown(report);
    expect(md).toContain('# Stellar Anchor Compliance Leaderboard');
    expect(md).toContain('| 1 | alpha.example | 100 |');
    expect(md).toContain('## Top Rule Violations');

    const json = JSON.parse(aggregator.renderJson(report)) as typeof report;
    expect(json.entries).toHaveLength(4);

    const html = aggregator.renderHtml(report);
    expect(html).toContain('<!DOCTYPE html>');
    expect(html).toContain('alpha.example');
  });

  it('supports custom configurable weights and rejects invalid weights', () => {
    const custom = new EcosystemLeaderboardAggregator({
      weights: {
        sep1Syntax: 1,
        securityTls: 0,
        onChainIntegrity: 0,
        sepInteroperability: 0,
        documentation: 0,
      },
    });
    const report = custom.aggregate([
      {
        domain: 'sec-only-issue.example',
        result: {
          ok: false,
          diagnostics: [diag('security/tls-version', 'error', 'security')],
        },
      },
    ]);
    // Because securityTls weight is 0, overall score remains 100.
    expect(report.entries[0]?.overallScore).toBe(100);

    expect(() => new EcosystemLeaderboardAggregator({ weights: { sep1Syntax: -1 } })).toThrow(
      /Invalid weight/,
    );
    expect(
      () =>
        new EcosystemLeaderboardAggregator({
          weights: {
            sep1Syntax: 0,
            securityTls: 0,
            onChainIntegrity: 0,
            sepInteroperability: 0,
            documentation: 0,
          },
        }),
    ).toThrow(/sum to a positive/);
  });
});

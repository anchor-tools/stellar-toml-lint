/**
 * Ecosystem-wide multi-domain anchor health leaderboard and percentile ranking aggregator.
 *
 * Computes normalized weighted compliance scores across 5 pillars, cohort percentile
 * distributions (p25, p50, p75, p90), deterministic tier badges, and top-10 rule violations.
 */
import type { Diagnostic, LintResult } from '../types.js';

export type PillarName =
  'sep1Syntax' | 'securityTls' | 'onChainIntegrity' | 'sepInteroperability' | 'documentation';

export type TierBadge = 'Platinum' | 'Gold' | 'Silver' | 'Bronze' | 'Needs Attention';

export type PillarWeights = Record<PillarName, number>;

export const DEFAULT_PILLAR_WEIGHTS: Readonly<PillarWeights> = {
  sep1Syntax: 0.25,
  securityTls: 0.25,
  onChainIntegrity: 0.2,
  sepInteroperability: 0.15,
  documentation: 0.15,
};

export interface AnchorBatchInput {
  domain: string;
  result: Pick<LintResult, 'diagnostics' | 'ok'>;
}

export interface AnchorLeaderboardEntry {
  rank: number;
  domain: string;
  overallScore: number;
  percentileRank: number;
  tier: TierBadge;
  errorCount: number;
  warningCount: number;
  infoCount: number;
  pillarScores: Record<PillarName, number>;
}

export interface TopViolationEntry {
  rule: string;
  count: number;
  affectedAnchors: number;
}

export interface CohortStatistics {
  totalAnchors: number;
  mean: number;
  median: number;
  p25: number;
  p50: number;
  p75: number;
  p90: number;
  min: number;
  max: number;
}

export interface LeaderboardReport {
  generatedAt: string;
  weights: PillarWeights;
  statistics: CohortStatistics;
  entries: AnchorLeaderboardEntry[];
  topViolations: TopViolationEntry[];
}

export interface LeaderboardOptions {
  weights?: Partial<PillarWeights>;
  generatedAt?: string;
}

function classifyPillar(d: Diagnostic): PillarName {
  if (d.category === 'security' || d.rule.startsWith('security/') || d.rule.includes('tls')) {
    return 'securityTls';
  }
  if (
    d.category === 'network' ||
    d.category === 'validators' ||
    d.rule.startsWith('horizon/') ||
    d.rule.startsWith('soroban/')
  ) {
    return 'onChainIntegrity';
  }
  if (
    d.category === 'sep12' ||
    d.rule.startsWith('sep') ||
    d.rule.includes('federation') ||
    d.rule.includes('transfer')
  ) {
    return 'sepInteroperability';
  }
  if (d.category === 'documentation' || d.category === 'principals') {
    return 'documentation';
  }
  return 'sep1Syntax';
}

export function assignTierBadge(score: number): TierBadge {
  if (score >= 95) return 'Platinum';
  if (score >= 85) return 'Gold';
  if (score >= 70) return 'Silver';
  if (score >= 50) return 'Bronze';
  return 'Needs Attention';
}

/**
 * Compute linear-interpolated percentile (0-100) over a sorted ascending array.
 */
export function computePercentile(sortedAsc: readonly number[], p: number): number {
  if (sortedAsc.length === 0) return 0;
  if (sortedAsc.length === 1) return sortedAsc[0]!;
  const clamped = Math.max(0, Math.min(100, p));
  const idx = (clamped / 100) * (sortedAsc.length - 1);
  const lo = Math.floor(idx);
  const hi = Math.ceil(idx);
  if (lo === hi) return Number(sortedAsc[lo]!.toFixed(2));
  const weight = idx - lo;
  const val = sortedAsc[lo]! * (1 - weight) + sortedAsc[hi]! * weight;
  return Number(val.toFixed(2));
}

function normalizeWeights(custom?: Partial<PillarWeights>): PillarWeights {
  const merged: PillarWeights = {
    sep1Syntax: custom?.sep1Syntax ?? DEFAULT_PILLAR_WEIGHTS.sep1Syntax,
    securityTls: custom?.securityTls ?? DEFAULT_PILLAR_WEIGHTS.securityTls,
    onChainIntegrity: custom?.onChainIntegrity ?? DEFAULT_PILLAR_WEIGHTS.onChainIntegrity,
    sepInteroperability: custom?.sepInteroperability ?? DEFAULT_PILLAR_WEIGHTS.sepInteroperability,
    documentation: custom?.documentation ?? DEFAULT_PILLAR_WEIGHTS.documentation,
  };

  for (const [k, v] of Object.entries(merged)) {
    if (!Number.isFinite(v) || v < 0) {
      throw new Error(`Invalid weight for pillar "${k}": ${v}`);
    }
  }
  const sum = Object.values(merged).reduce((acc, v) => acc + v, 0);
  if (sum <= 0) {
    throw new Error('Pillar weights must sum to a positive number');
  }
  return {
    sep1Syntax: merged.sep1Syntax / sum,
    securityTls: merged.securityTls / sum,
    onChainIntegrity: merged.onChainIntegrity / sum,
    sepInteroperability: merged.sepInteroperability / sum,
    documentation: merged.documentation / sum,
  };
}

function escapeHtml(value: string): string {
  return value
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

export class EcosystemLeaderboardAggregator {
  private readonly weights: PillarWeights;

  constructor(options: LeaderboardOptions = {}) {
    this.weights = normalizeWeights(options.weights);
  }

  aggregate(
    inputs: readonly AnchorBatchInput[],
    generatedAt = new Date().toISOString(),
  ): LeaderboardReport {
    const violationCounts = new Map<string, number>();
    const violationAnchors = new Map<string, Set<string>>();

    const scored = inputs.map((item) => {
      const penalties: Record<PillarName, number> = {
        sep1Syntax: 0,
        securityTls: 0,
        onChainIntegrity: 0,
        sepInteroperability: 0,
        documentation: 0,
      };
      let errorCount = 0;
      let warningCount = 0;
      let infoCount = 0;

      for (const d of item.result.diagnostics) {
        const pillar = classifyPillar(d);
        if (d.severity === 'error') {
          errorCount += 1;
          penalties[pillar] += 25;
        } else if (d.severity === 'warning') {
          warningCount += 1;
          penalties[pillar] += 10;
        } else {
          infoCount += 1;
          penalties[pillar] += 2;
        }

        violationCounts.set(d.rule, (violationCounts.get(d.rule) ?? 0) + 1);
        let anchorSet = violationAnchors.get(d.rule);
        if (!anchorSet) {
          anchorSet = new Set<string>();
          violationAnchors.set(d.rule, anchorSet);
        }
        anchorSet.add(item.domain);
      }

      const pillarScores: Record<PillarName, number> = {
        sep1Syntax: Math.max(0, 100 - penalties.sep1Syntax),
        securityTls: Math.max(0, 100 - penalties.securityTls),
        onChainIntegrity: Math.max(0, 100 - penalties.onChainIntegrity),
        sepInteroperability: Math.max(0, 100 - penalties.sepInteroperability),
        documentation: Math.max(0, 100 - penalties.documentation),
      };

      const overallScore = Number(
        (
          pillarScores.sep1Syntax * this.weights.sep1Syntax +
          pillarScores.securityTls * this.weights.securityTls +
          pillarScores.onChainIntegrity * this.weights.onChainIntegrity +
          pillarScores.sepInteroperability * this.weights.sepInteroperability +
          pillarScores.documentation * this.weights.documentation
        ).toFixed(2),
      );

      return {
        domain: item.domain,
        overallScore,
        errorCount,
        warningCount,
        infoCount,
        pillarScores,
      };
    });

    // Deterministic sort: highest score first, alphabetical by domain on ties.
    scored.sort((a, b) => b.overallScore - a.overallScore || a.domain.localeCompare(b.domain));

    const sortedAsc = scored.map((s) => s.overallScore).sort((a, b) => a - b);
    const total = scored.length;

    const entries: AnchorLeaderboardEntry[] = scored.map((s, idx) => {
      const belowOrEqual = sortedAsc.filter((v) => v <= s.overallScore).length;
      const percentileRank = total > 0 ? Number(((belowOrEqual / total) * 100).toFixed(2)) : 0;
      return {
        rank: idx + 1,
        domain: s.domain,
        overallScore: s.overallScore,
        percentileRank,
        tier: assignTierBadge(s.overallScore),
        errorCount: s.errorCount,
        warningCount: s.warningCount,
        infoCount: s.infoCount,
        pillarScores: s.pillarScores,
      };
    });

    const mean =
      total > 0 ? Number((sortedAsc.reduce((acc, v) => acc + v, 0) / total).toFixed(2)) : 0;
    const p50 = computePercentile(sortedAsc, 50);

    const statistics: CohortStatistics = {
      totalAnchors: total,
      mean,
      median: p50,
      p25: computePercentile(sortedAsc, 25),
      p50,
      p75: computePercentile(sortedAsc, 75),
      p90: computePercentile(sortedAsc, 90),
      min: total > 0 ? sortedAsc[0]! : 0,
      max: total > 0 ? sortedAsc[total - 1]! : 0,
    };

    const topViolations: TopViolationEntry[] = Array.from(violationCounts.entries())
      .map(([rule, count]) => ({
        rule,
        count,
        affectedAnchors: violationAnchors.get(rule)?.size ?? 0,
      }))
      .sort((a, b) => b.count - a.count || a.rule.localeCompare(b.rule))
      .slice(0, 10);

    return {
      generatedAt,
      weights: this.weights,
      statistics,
      entries,
      topViolations,
    };
  }

  renderMarkdown(report: LeaderboardReport): string {
    const lines: string[] = [
      '# Stellar Anchor Compliance Leaderboard',
      '',
      `- **Anchors Evaluated:** ${report.statistics.totalAnchors}`,
      `- **Mean:** ${report.statistics.mean} | **Median (p50):** ${report.statistics.median} | **p25:** ${report.statistics.p25} | **p75:** ${report.statistics.p75} | **p90:** ${report.statistics.p90}`,
      '',
      '| Rank | Domain | Score | Percentile | Tier | Errors | Warnings |',
      '| ---: | --- | ---: | ---: | --- | ---: | ---: |',
    ];

    for (const e of report.entries) {
      lines.push(
        `| ${e.rank} | ${e.domain} | ${e.overallScore} | ${e.percentileRank}% | ${e.tier} | ${e.errorCount} | ${e.warningCount} |`,
      );
    }

    if (report.topViolations.length > 0) {
      lines.push(
        '',
        '## Top Rule Violations',
        '',
        '| Rule | Count | Affected Anchors |',
        '| --- | ---: | ---: |',
      );
      for (const v of report.topViolations) {
        lines.push(`| ${v.rule} | ${v.count} | ${v.affectedAnchors} |`);
      }
    }

    return `${lines.join('\n')}\n`;
  }

  renderJson(report: LeaderboardReport): string {
    return `${JSON.stringify(report, null, 2)}\n`;
  }

  renderHtml(report: LeaderboardReport): string {
    const rows = report.entries
      .map(
        (e) =>
          `<tr><td>${e.rank}</td><td>${escapeHtml(e.domain)}</td><td>${e.overallScore}</td><td>${e.percentileRank}%</td><td>${escapeHtml(e.tier)}</td><td>${e.errorCount}</td><td>${e.warningCount}</td></tr>`,
      )
      .join('\n');

    return [
      '<!DOCTYPE html>',
      '<html lang="en">',
      '<head><meta charset="utf-8"><title>Stellar Anchor Compliance Leaderboard</title></head>',
      '<body>',
      '<h1>Stellar Anchor Compliance Leaderboard</h1>',
      `<p>Anchors: ${report.statistics.totalAnchors} | Mean: ${report.statistics.mean} | Median: ${report.statistics.median} | p25: ${report.statistics.p25} | p75: ${report.statistics.p75} | p90: ${report.statistics.p90}</p>`,
      '<table>',
      '<thead><tr><th>Rank</th><th>Domain</th><th>Score</th><th>Percentile</th><th>Tier</th><th>Errors</th><th>Warnings</th></tr></thead>',
      `<tbody>\n${rows}\n</tbody>`,
      '</table>',
      '</body>',
      '</html>',
      '',
    ].join('\n');
  }
}

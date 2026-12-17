import { afterEach, describe, expect, it } from 'vitest';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  AuditHistoryWarehouse,
  WAREHOUSE_SCHEMA_VERSION,
  computeReadinessScore,
  renderTrendText,
  sha256Hex,
} from '../../src/analytics/auditWarehouse.js';
import type { Diagnostic } from '../../src/types.js';

const tempDirs: string[] = [];

function makeTempPath(filename: string): string {
  const dir = mkdtempSync(join(tmpdir(), 'stellar-toml-audit-'));
  tempDirs.push(dir);
  return join(dir, filename);
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop()!;
    rmSync(dir, { recursive: true, force: true });
  }
});

function diag(
  rule: string,
  severity: 'error' | 'warning' | 'info' = 'error',
  path?: string,
): Diagnostic {
  return {
    rule,
    severity,
    category: 'general',
    message: `violation ${rule}`,
    ...(path ? { path } : {}),
  };
}

describe('AuditHistoryWarehouse', () => {
  it('computes readiness scores and sha256 hashes deterministically', () => {
    expect(computeReadinessScore([])).toBe(100);
    expect(
      computeReadinessScore([diag('a', 'error'), diag('b', 'warning'), diag('c', 'info')]),
    ).toBe(79);
    expect(
      computeReadinessScore(Array.from({ length: 10 }, (_, i) => diag(`r${i}`, 'error'))),
    ).toBe(0);
    expect(sha256Hex('VERSION="2.0.0"')).toHaveLength(64);
  });

  it('rejects invalid constructor or uninitialized usage', () => {
    expect(() => new AuditHistoryWarehouse({ dbPath: '' })).toThrow(/non-empty dbPath/);
    const w = new AuditHistoryWarehouse({ dbPath: makeTempPath('uninit.jsonl'), backend: 'jsonl' });
    expect(() => w.getRuns()).toThrow(/not initialized/);
  });

  for (const backend of ['jsonl', 'auto'] as const) {
    describe(`backend=${backend}`, () => {
      it('records runs, tracks schema version, trends, flapping rules, MTTR, regressions, and prunes', async () => {
        const dbPath = makeTempPath(`warehouse-${backend}.db`);
        const warehouse = new AuditHistoryWarehouse({ dbPath, backend });
        await warehouse.init();
        // Second init is a no-op.
        await warehouse.init();

        expect(warehouse.getSchemaVersion()).toBe(WAREHOUSE_SCHEMA_VERSION);

        const now = new Date('2026-06-15T12:00:00.000Z');
        const daysAgo = (d: number) =>
          new Date(now.getTime() - d * 24 * 60 * 60 * 1000).toISOString();

        // Day -40: old run (should be pruned with retainDays=30 and excluded from 30d trend)
        warehouse.recordRun({
          domain: 'anchor.example',
          file: 'stellar.toml',
          content: 'VERSION="2.0.0"\n',
          result: {
            diagnostics: [diag('general/network-passphrase', 'error', 'NETWORK_PASSPHRASE')],
          },
          timestamp: daysAgo(40),
        });

        // Day -10: rule A appears
        warehouse.recordRun({
          domain: 'anchor.example',
          content: 'VERSION="2.0.0"\n# v2',
          result: { diagnostics: [diag('security/tls-version', 'error')] },
          timestamp: daysAgo(10),
        });

        // Day -8: rule A resolved (MTTR = 48h), clean run (score 100)
        warehouse.recordRun({
          domain: 'anchor.example',
          content: 'VERSION="2.0.0"\n# v3',
          result: { diagnostics: [] },
          timestamp: daysAgo(8),
        });

        // Day -5: rule A re-appears (flapping)
        warehouse.recordRun({
          domain: 'anchor.example',
          content: 'VERSION="2.0.0"\n# v4',
          result: { diagnostics: [diag('security/tls-version', 'warning')] },
          timestamp: daysAgo(5),
        });

        // Day -2: rule A resolved again (MTTR episode 2 = 72h -> mean 60h), plus big regression
        warehouse.recordRun({
          domain: 'anchor.example',
          content: 'VERSION="2.0.0"\n# v5',
          result: {
            diagnostics: [
              diag('currencies/issuer-invalid', 'error'),
              diag('currencies/code-invalid', 'error'),
              diag('documentation/org-url', 'info'),
            ],
          },
          timestamp: daysAgo(2),
        });

        // Verify 7d, 30d, 90d trends
        const trend7 = warehouse.getScoreTrend('anchor.example', '7d', now);
        expect(trend7.windowDays).toBe(7);
        expect(trend7.points).toHaveLength(2);

        const trend30 = warehouse.getScoreTrend('anchor.example', '30d', now);
        expect(trend30.windowDays).toBe(30);
        expect(trend30.points).toHaveLength(4);
        expect(trend30.latestScore).toBe(69);
        expect(trend30.maxScore).toBe(100);
        expect(trend30.minScore).toBe(69);

        const trend90 = warehouse.getScoreTrend('anchor.example', '90d', now);
        expect(trend90.points).toHaveLength(5);

        const trendCustom = warehouse.getScoreTrend('anchor.example', 15, now);
        expect(trendCustom.points).toHaveLength(4);

        // Flapping detection
        const flapping = warehouse.detectFlappingRules('anchor.example', 2);
        expect(flapping.some((f) => f.rule === 'security/tls-version' && f.transitions >= 3)).toBe(
          true,
        );

        // MTTR computation: episode 1 = 48h, episode 2 = 72h => mean = 60h
        const mttr = warehouse.computeMttr('anchor.example');
        const tlsMttr = mttr.find((m) => m.rule === 'security/tls-version');
        expect(tlsMttr).toBeDefined();
        expect(tlsMttr!.resolvedEpisodes).toBe(2);
        expect(tlsMttr!.meanTimeToRemediateHours).toBe(60);

        // Regression alert
        const regression = warehouse.detectRegression('anchor.example', 5);
        expect(regression.detected).toBe(true);
        expect(regression.latestScore).toBe(69);
        expect(regression.drop).toBeGreaterThan(5);

        const text = renderTrendText(trend30, regression);
        expect(text).toContain('REGRESSION ALERT');
        expect(text).toContain('anchor.example');

        // Retention pruning
        const pruned = warehouse.prune(30, now);
        expect(pruned).toBe(1);
        expect(warehouse.getRuns('anchor.example')).toHaveLength(4);
        expect(warehouse.getRuns()).toHaveLength(4);

        // Empty domain queries
        const emptyTrend = warehouse.getScoreTrend('unknown.example', '7d', now);
        expect(emptyTrend.points).toHaveLength(0);
        expect(emptyTrend.latestScore).toBeNull();
        expect(warehouse.detectFlappingRules('unknown.example')).toEqual([]);
        expect(warehouse.computeMttr('unknown.example')).toEqual([]);
        expect(warehouse.detectRegression('unknown.example').detected).toBe(false);

        // Invalid window / retainDays
        expect(() => warehouse.getScoreTrend('anchor.example', -1, now)).toThrow(/Invalid trend/);
        expect(() =>
          warehouse.getScoreTrend('anchor.example', '1y' as unknown as '7d', now),
        ).toThrow(/Unsupported trend/);
        expect(() => warehouse.prune(-5, now)).toThrow(/Invalid retainDays/);

        warehouse.close();
      });
    });
  }
});

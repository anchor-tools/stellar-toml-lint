import { describe, expect, it, vi } from 'vitest';
import {
  SANCTIONS_WATCHLISTS,
  SanctionsRefreshCadenceChecker,
} from '../../src/compliance/sanctionsCadenceChecker.js';

const NOW = Date.parse('2026-12-18T12:00:00Z');
function policy() {
  return {
    provider: {
      name: 'Screening Partner',
      policy_url: 'https://screen.example/policy',
      sla: 'P1D',
    },
    regulated_fiat_corridor: true,
    fail_open: false,
    watchlists: SANCTIONS_WATCHLISTS.map((list) => ({
      list,
      refresh_interval: 'PT1H',
      last_refreshed_at: '2026-12-18T11:30:00Z',
      snapshot_sha256: 'a'.repeat(64),
    })),
  };
}
const checker = () => new SanctionsRefreshCadenceChecker({ now: () => NOW });

describe('SanctionsRefreshCadenceChecker', () => {
  it('exports fresh, machine-readable provider and watchlist evidence', () => {
    const result = checker().check(policy());
    expect(result).toMatchObject({
      ok: true,
      checkedAt: '2026-12-18T12:00:00.000Z',
      provider: 'Screening Partner',
      maximumRefreshSeconds: 86400,
      findings: [],
    });
    expect(result.watchlists).toHaveLength(4);
    expect(result.watchlists[0]).toMatchObject({
      list: 'OFAC_SDN',
      refreshSeconds: 3600,
      ageSeconds: 1800,
      snapshotSha256: 'a'.repeat(64),
    });
  });
  it('uses Date.now by default without timezone-dependent tests', () => {
    const clock = vi.spyOn(Date, 'now').mockReturnValue(NOW);
    try {
      expect(new SanctionsRefreshCadenceChecker().check(policy()).ok).toBe(true);
    } finally {
      clock.mockRestore();
    }
  });
  it.each([0, -1, NaN, Infinity, Number.MAX_VALUE])(
    'rejects invalid maximum %s',
    (maximumRefreshSeconds) => {
      expect(() => new SanctionsRefreshCadenceChecker({ maximumRefreshSeconds })).toThrow();
    },
  );
  it('rejects invalid mandatory lists and clocks', () => {
    expect(
      () => new SanctionsRefreshCadenceChecker({ requiredWatchlists: ['OFAC_SDN', 'OFAC_SDN'] }),
    ).toThrow();
    expect(
      () => new SanctionsRefreshCadenceChecker({ requiredWatchlists: ['UNKNOWN' as any] }),
    ).toThrow();
    for (const now of [NaN, Infinity, 9e15])
      expect(() =>
        new SanctionsRefreshCadenceChecker({ now: () => now }).check(policy()),
      ).toThrow();
  });
  it.each([null, [], 'policy', 4])('rejects malformed top-level input %s', (input) => {
    expect(checker().check(input).findings[0]?.rule).toBe('sanctions/invalid-policy');
  });
  it.each([
    [
      'missing-provider',
      (p: any) => {
        delete p.provider;
      },
    ],
    [
      'provider-name',
      (p: any) => {
        p.provider.name = '';
      },
    ],
    [
      'provider-url',
      (p: any) => {
        p.provider.policy_url = 'invalid';
      },
    ],
    [
      'provider-http',
      (p: any) => {
        p.provider.policy_url = 'http://screen.example';
      },
    ],
    [
      'provider-username',
      (p: any) => {
        p.provider.policy_url = 'https://user@screen.example';
      },
    ],
    [
      'provider-password',
      (p: any) => {
        p.provider.policy_url = 'https://:pass@screen.example';
      },
    ],
    [
      'provider-duration',
      (p: any) => {
        p.provider.sla = 'P1M';
      },
    ],
    [
      'provider-slow',
      (p: any) => {
        p.provider.sla = 'P2D';
      },
    ],
    [
      'corridor-type',
      (p: any) => {
        p.regulated_fiat_corridor = 'false';
      },
    ],
    [
      'failure-type',
      (p: any) => {
        p.fail_open = 0;
      },
    ],
    [
      'watchlists-type',
      (p: any) => {
        p.watchlists = {};
      },
    ],
    [
      'missing-lists',
      (p: any) => {
        p.watchlists = [];
      },
    ],
    [
      'entry-type',
      (p: any) => {
        p.watchlists[0] = null;
      },
    ],
    [
      'unknown-list',
      (p: any) => {
        p.watchlists[0].list = 'OFAC';
      },
    ],
    [
      'duplicate-list',
      (p: any) => {
        p.watchlists.push(p.watchlists[0]);
      },
    ],
    [
      'bad-interval',
      (p: any) => {
        p.watchlists[0].refresh_interval = 'PT';
      },
    ],
    [
      'too-slow',
      (p: any) => {
        p.watchlists[0].refresh_interval = 'PT25H';
      },
    ],
    [
      'sla-breach',
      (p: any) => {
        p.provider.sla = 'PT30M';
      },
    ],
    [
      'timestamp-type',
      (p: any) => {
        p.watchlists[0].last_refreshed_at = null;
      },
    ],
    [
      'timestamp-naive',
      (p: any) => {
        p.watchlists[0].last_refreshed_at = '2026-12-18T11:30:00';
      },
    ],
    [
      'timestamp-future',
      (p: any) => {
        p.watchlists[0].last_refreshed_at = '2026-12-18T12:00:01Z';
      },
    ],
    [
      'timestamp-stale',
      (p: any) => {
        p.watchlists[0].last_refreshed_at = '2026-12-18T10:59:59Z';
      },
    ],
    [
      'hash-type',
      (p: any) => {
        p.watchlists[0].snapshot_sha256 = 4;
      },
    ],
    [
      'hash-length',
      (p: any) => {
        p.watchlists[0].snapshot_sha256 = 'x'.repeat(64);
      },
    ],
  ])('rejects %s', (_, mutate) => {
    const input = policy();
    mutate(input);
    expect(checker().check(input).ok).toBe(false);
  });
  it('marks regulated fail-open as critical but permits an explicit unregulated policy', () => {
    const input = policy();
    input.fail_open = true;
    expect(checker().check(input).findings).toContainEqual(
      expect.objectContaining({ rule: 'sanctions/unsafe-fail-open', severity: 'critical' }),
    );
    input.regulated_fiat_corridor = false;
    expect(checker().check(input).ok).toBe(true);
  });
  it('accepts an exact freshness boundary and configurable required lists / maximum', () => {
    const input = policy();
    input.watchlists = [input.watchlists[0]!];
    input.watchlists[0]!.last_refreshed_at = '2026-12-18T11:00:00Z';
    expect(
      new SanctionsRefreshCadenceChecker({
        now: () => NOW,
        maximumRefreshSeconds: 3600,
        requiredWatchlists: ['OFAC_SDN'],
      }).check({ ...input, provider: { ...input.provider, sla: 'PT1H' } }).ok,
    ).toBe(true);
  });
});

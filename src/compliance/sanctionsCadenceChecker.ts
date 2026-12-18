import { errorMessage, fixedDurationSeconds, record, text, timestamp } from './common.js';
import type { ComplianceFinding } from './common.js';

export const SANCTIONS_WATCHLISTS = ['OFAC_SDN', 'UN_SC', 'EU_CFSP', 'UK_OFSI'] as const;
export type SanctionsWatchlist = (typeof SANCTIONS_WATCHLISTS)[number];

export interface SanctionsCadenceOptions {
  now?: () => number;
  maximumRefreshSeconds?: number;
  requiredWatchlists?: readonly SanctionsWatchlist[];
}

export interface SanctionsAttestation {
  ok: boolean;
  checkedAt: string;
  provider: string | null;
  maximumRefreshSeconds: number;
  watchlists: {
    list: string;
    refreshSeconds: number;
    lastRefreshedAt: string;
    ageSeconds: number;
    snapshotSha256: string;
  }[];
  findings: ComplianceFinding[];
}

/** Audits declarations and their freshness, not the contents or authenticity of a watchlist. */
export class SanctionsRefreshCadenceChecker {
  private readonly now: () => number;
  private readonly maximum: number;
  private readonly required: readonly SanctionsWatchlist[];

  constructor(options: SanctionsCadenceOptions = {}) {
    this.now = options.now ?? Date.now;
    this.maximum = options.maximumRefreshSeconds ?? 86400;
    this.required = options.requiredWatchlists ?? SANCTIONS_WATCHLISTS;
    if (
      !Number.isFinite(this.maximum) ||
      this.maximum <= 0 ||
      this.maximum > Number.MAX_SAFE_INTEGER
    ) {
      throw new Error('maximumRefreshSeconds must be positive and finite');
    }
    if (
      new Set(this.required).size !== this.required.length ||
      this.required.some((list) => !SANCTIONS_WATCHLISTS.includes(list))
    ) {
      throw new Error('Invalid required watchlists');
    }
  }

  check(input: unknown): SanctionsAttestation {
    const now = this.now();
    if (!Number.isFinite(now) || Math.abs(now) > 8.64e15)
      throw new Error('Invalid reference clock');
    const findings: ComplianceFinding[] = [];
    const result: SanctionsAttestation = {
      ok: false,
      checkedAt: new Date(now).toISOString(),
      provider: null,
      maximumRefreshSeconds: this.maximum,
      watchlists: [],
      findings,
    };
    const add = (
      rule: string,
      path: string,
      message: string,
      severity: ComplianceFinding['severity'] = 'error',
    ): void => {
      findings.push({ rule: `sanctions/${rule}`, path, message, severity });
    };
    let policy: Record<string, unknown>;
    try {
      policy = record(input);
    } catch (error) {
      add('invalid-policy', '', errorMessage(error));
      return result;
    }
    let providerSla = this.maximum;
    try {
      const provider = record(policy.provider);
      result.provider = text(provider.name);
      const url = new URL(text(provider.policy_url));
      if (url.protocol !== 'https:' || url.username || url.password)
        throw new Error('Provider policy_url must use HTTPS without credentials');
      providerSla = fixedDurationSeconds(provider.sla);
      if (providerSla > this.maximum)
        add(
          'provider-sla-exceeded',
          'provider.sla',
          'Provider SLA exceeds the configured refresh maximum',
        );
    } catch (error) {
      add('invalid-provider', 'provider', errorMessage(error));
    }
    if (typeof policy.regulated_fiat_corridor !== 'boolean')
      add(
        'missing-corridor-policy',
        'regulated_fiat_corridor',
        'Declare whether this is a regulated fiat corridor',
      );
    if (typeof policy.fail_open !== 'boolean')
      add('missing-failure-policy', 'fail_open', 'Declare a boolean fail_open policy');
    if (policy.fail_open === true && policy.regulated_fiat_corridor === true) {
      add(
        'unsafe-fail-open',
        'fail_open',
        'Regulated fiat screening must fail closed when lists or the provider are unavailable',
        'critical',
      );
    }
    const seen = new Set<string>();
    if (!Array.isArray(policy.watchlists))
      add('invalid-watchlists', 'watchlists', 'Expected an array of watchlist declarations');
    else
      for (const [index, raw] of policy.watchlists.entries()) {
        const path = `watchlists[${index}]`;
        try {
          const entry = record(raw);
          const list = text(entry.list);
          if (!SANCTIONS_WATCHLISTS.some((known) => known === list))
            throw new Error(`Unknown watchlist ${list}`);
          if (seen.has(list)) throw new Error(`Duplicate watchlist ${list}`);
          seen.add(list);
          const refreshSeconds = fixedDurationSeconds(entry.refresh_interval);
          const lastRefreshedAt = text(entry.last_refreshed_at);
          const ageSeconds = (now - timestamp(lastRefreshedAt)) / 1000;
          const snapshotSha256 = text(entry.snapshot_sha256);
          if (!/^[a-fA-F0-9]{64}$/.test(snapshotSha256))
            throw new Error('Expected a 32-byte SHA-256 snapshot hash in hex');
          result.watchlists.push({
            list,
            refreshSeconds,
            lastRefreshedAt,
            ageSeconds,
            snapshotSha256,
          });
          if (refreshSeconds > this.maximum || refreshSeconds > providerSla)
            add(
              'refresh-interval-exceeded',
              `${path}.refresh_interval`,
              'Declared refresh interval exceeds the regulatory maximum or provider SLA',
            );
          if (ageSeconds < 0)
            add('future-refresh', `${path}.last_refreshed_at`, 'Last refresh is in the future');
          else if (ageSeconds > Math.min(refreshSeconds, providerSla, this.maximum))
            add(
              'stale-watchlist',
              `${path}.last_refreshed_at`,
              'Watchlist has not been refreshed within its declared interval and SLA',
            );
        } catch (error) {
          add('invalid-watchlist', path, errorMessage(error));
        }
      }
    for (const list of this.required)
      if (!seen.has(list))
        add('missing-watchlist', 'watchlists', `Missing mandatory watchlist ${list}`);
    result.ok = findings.length === 0;
    return result;
  }
}

/**
 * Soroban multi-oracle medianizer staleness fallback and circuit-breaker
 * verifier.
 *
 * Crypto and anchor protocols aggregate several independent price feeds
 * through a medianizer. A single stale feed, flash-crash outlier, or missing
 * quorum fallback causes bad liquidations. All normalization and dispersion
 * math uses exact BigInt at a unified 14-decimal fixed-point scale.
 */
import type { Diagnostic } from '../types.js';

export const ORACLE_STALE_FEED_RULE = 'soroban/oracle-stale-feed';
export const ORACLE_QUORUM_RULE = 'soroban/oracle-quorum-insufficient';
export const ORACLE_OUTLIER_RULE = 'soroban/oracle-outlier-deviation';
export const ORACLE_FALLBACK_RULE = 'soroban/oracle-fallback-insufficient';

export const ORACLE_TARGET_DECIMALS = 14;

export interface OracleFeedSnapshot {
  source?: string;
  price: string | number | bigint;
  decimals: number;
  timestamp: number;
  weight?: number;
  heartbeatSeconds?: number;
}

export interface OracleMedianizerConfig {
  feeds: OracleFeedSnapshot[];
  fallbackFeeds?: OracleFeedSnapshot[];
  maxDeviationBps?: number | string;
  minQuorum?: number;
  defaultHeartbeatSeconds?: number;
  /** Current Unix time in seconds; injectable for deterministic tests. */
  now?: number;
}

export interface EvaluatedFeed {
  source?: string;
  stale: boolean;
  normalizedPrice: bigint;
  deviationBps: bigint;
  outlier: boolean;
  weight: number;
}

export interface OracleAuditResult {
  median: bigint;
  activeCount: number;
  totalCount: number;
  quorumMet: boolean;
  fallbackActivated: boolean;
  fallbackQuorumMet: boolean;
  minQuorum: number;
  feeds: EvaluatedFeed[];
  findings: string[];
  diagnostics: Diagnostic[];
  safe: boolean;
}

function toBigInt(value: string | number | bigint): bigint {
  if (typeof value === 'bigint') return value;
  if (typeof value === 'number') return BigInt(Math.trunc(value));
  return BigInt(value);
}

/** Normalizes a price with `decimals` to the unified 14-decimal scale. */
export function normalizePrice(price: string | number | bigint, decimals: number): bigint {
  const value = toBigInt(price);
  if (decimals === ORACLE_TARGET_DECIMALS) return value;
  const scale = 10n ** BigInt(Math.abs(decimals - ORACLE_TARGET_DECIMALS));
  if (decimals < ORACLE_TARGET_DECIMALS) {
    return value * scale;
  }
  const negative = value < 0n;
  const abs = negative ? -value : value;
  // Truncate toward zero (floor on magnitude), matching integer division.
  const result = abs / scale;
  return negative ? -result : result;
}

function weightedMedian(prices: bigint[], weights: number[]): bigint {
  if (prices.length === 0) return 0n;
  const indexed = prices.map((price, index) => ({ price, weight: weights[index] ?? 1 }));
  indexed.sort((a, b) => (a.price < b.price ? -1 : a.price > b.price ? 1 : 0));
  const totalWeight = indexed.reduce((sum, item) => sum + item.weight, 0);
  if (totalWeight <= 0) {
    const mid = Math.floor(indexed.length / 2);
    const upper = indexed[mid]?.price ?? 0n;
    if (indexed.length % 2 === 1) return upper;
    const lower = indexed[mid - 1]?.price ?? upper;
    return (lower + upper) / 2n;
  }
  let cumulative = 0;
  for (let index = 0; index < indexed.length; index++) {
    const item = indexed[index] as { price: bigint; weight: number };
    cumulative += item.weight;
    if (cumulative * 2 > totalWeight) return item.price;
    if (cumulative * 2 === totalWeight) {
      const next = indexed[index + 1];
      return next === undefined ? item.price : (item.price + next.price) / 2n;
    }
  }
  return indexed[indexed.length - 1]?.price ?? 0n;
}

/** Computes exact deviation in basis points from a reference price. */
export function deviationBps(price: bigint, reference: bigint): bigint {
  if (reference === 0n) return price === 0n ? 0n : 10_000n;
  const diff = price > reference ? price - reference : reference - price;
  return (diff * 10_000n) / reference;
}

export class OracleMedianizerVerifier {
  audit(config: OracleMedianizerConfig): OracleAuditResult {
    const now = config.now ?? Math.floor(Date.now() / 1000);
    const feeds = config.feeds ?? [];
    const totalCount = feeds.length;
    const minQuorum = config.minQuorum ?? Math.ceil((totalCount + 1) / 2);
    const maxDeviationBps = toBigInt(config.maxDeviationBps ?? 500n);
    const defaultHeartbeat = config.defaultHeartbeatSeconds ?? 300;
    const findings: string[] = [];
    const diagnostics: Diagnostic[] = [];

    const evaluate = (
      snapshot: OracleFeedSnapshot,
    ): { stale: boolean; normalizedPrice: bigint; weight: number; source?: string } => {
      const heartbeat = snapshot.heartbeatSeconds ?? defaultHeartbeat;
      const stale = now - snapshot.timestamp > heartbeat;
      return {
        stale,
        normalizedPrice: normalizePrice(snapshot.price, snapshot.decimals),
        weight: snapshot.weight ?? 1,
        ...(snapshot.source !== undefined ? { source: snapshot.source } : {}),
      };
    };

    const primaryEvaluated = feeds.map(evaluate);
    const active = primaryEvaluated.filter((feed) => !feed.stale);
    for (const feed of primaryEvaluated) {
      if (feed.stale) {
        findings.push(`stale feed${feed.source ? ` ${feed.source}` : ''}`);
        diagnostics.push({
          rule: ORACLE_STALE_FEED_RULE,
          severity: 'warning',
          category: 'network',
          message: `Oracle feed${feed.source ? ` ${feed.source}` : ''} is stale beyond its heartbeat`,
          suggestion: 'Refresh the feed or remove it from the medianizer quorum until it recovers.',
        });
      }
    }

    const quorumMet = active.length >= minQuorum;
    if (!quorumMet) {
      findings.push(`quorum ${active.length}/${minQuorum}`);
      diagnostics.push({
        rule: ORACLE_QUORUM_RULE,
        severity: 'error',
        category: 'network',
        message: `Only ${active.length} healthy feeds remain, below the minimum quorum of ${minQuorum}`,
        suggestion: 'Halt price-dependent operations or activate the fallback oracle set.',
      });
    }

    const median = weightedMedian(
      active.map((feed) => feed.normalizedPrice),
      active.map((feed) => feed.weight),
    );

    const evaluatedFeeds: EvaluatedFeed[] = primaryEvaluated.map((feed) => {
      const deviation = feed.stale ? 0n : deviationBps(feed.normalizedPrice, median);
      const outlier = !feed.stale && deviation > maxDeviationBps;
      if (outlier) {
        findings.push(`outlier${feed.source ? ` ${feed.source}` : ''}(${deviation}bps)`);
        diagnostics.push({
          rule: ORACLE_OUTLIER_RULE,
          severity: 'error',
          category: 'network',
          message: `Oracle feed${feed.source ? ` ${feed.source}` : ''} deviates ${deviation} bps from the median, above the ${maxDeviationBps} bps circuit breaker`,
          suggestion:
            'Exclude the outlier feed and verify the price source before resuming operations.',
        });
      }
      return {
        ...(feed.source !== undefined ? { source: feed.source } : {}),
        stale: feed.stale,
        normalizedPrice: feed.normalizedPrice,
        deviationBps: deviation,
        outlier,
        weight: feed.weight,
      };
    });

    let fallbackActivated = false;
    let fallbackQuorumMet = false;
    if (!quorumMet && config.fallbackFeeds !== undefined) {
      fallbackActivated = true;
      const fallbackActive = config.fallbackFeeds.map(evaluate).filter((feed) => !feed.stale);
      fallbackQuorumMet = fallbackActive.length >= minQuorum;
      if (!fallbackQuorumMet) {
        findings.push(`fallback quorum ${fallbackActive.length}/${minQuorum}`);
        diagnostics.push({
          rule: ORACLE_FALLBACK_RULE,
          severity: 'error',
          category: 'network',
          message: `Fallback oracle set has only ${fallbackActive.length} healthy feeds, below the quorum of ${minQuorum}`,
          suggestion:
            'Add more independent fallback feeds or fail closed when both oracles are unavailable.',
        });
      }
    }

    return {
      median,
      activeCount: active.length,
      totalCount,
      quorumMet,
      fallbackActivated,
      fallbackQuorumMet,
      minQuorum,
      feeds: evaluatedFeeds,
      findings,
      diagnostics,
      safe: diagnostics.every((diagnostic) => diagnostic.severity !== 'error'),
    };
  }
}

export function auditOracleMedianizer(config: OracleMedianizerConfig): OracleAuditResult {
  return new OracleMedianizerVerifier().audit(config);
}

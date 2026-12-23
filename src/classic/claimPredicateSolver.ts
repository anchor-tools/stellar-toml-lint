import { StrKey, xdr } from '@stellar/stellar-base';
import { horizonCollect, type HorizonOptions, type JsonRecord } from './horizonClient.js';

export const MAX_TIME = 9223372036854775807n;
/** stellar-core rejects predicate trees nested deeper than this. */
export const MAX_PREDICATE_DEPTH = 4;

export type PredicateNode =
  | { type: 'always' }
  | { type: 'never' }
  | { type: 'and' | 'or'; children: PredicateNode[] }
  | { type: 'not'; child: PredicateNode }
  | { type: 'beforeAbsoluteTime'; time: string }
  | { type: 'beforeRelativeTime'; seconds: string };

/** Inclusive range of ledger close times, in Unix seconds. */
export interface TimeInterval {
  start: bigint;
  end: bigint;
}

export type PredicateStatus = 'claimable' | 'pending' | 'expired' | 'unsatisfiable';

export interface ClaimableFinding {
  code:
    | 'UNSATISFIABLE_PREDICATE'
    | 'EXPIRED_PREDICATE'
    | 'MALFORMED_PREDICATE'
    | 'UNCLAIMABLE_FUNDS'
    | 'MISSING_RECLAIM_FALLBACK'
    | 'RESULTS_TRUNCATED';
  severity: 'high' | 'medium' | 'low';
  message: string;
  balanceId?: string;
  claimant?: string;
}

export interface PredicateReport {
  status: PredicateStatus;
  predicate: PredicateNode;
  /** Remaining claim windows from now on; an end of MAX_TIME means "never closes". */
  windows: { start: string; end: string }[];
  findings: ClaimableFinding[];
  ok: boolean;
}

export interface SolveOptions {
  /** Unix seconds; defaults to the current time. */
  now?: bigint;
  /** Creation time that relative predicates count from; defaults to `now`. */
  createdAt?: bigint;
}

export interface ClaimableBalanceTemplate {
  id?: string;
  sponsor?: string;
  clawbackEnabled?: boolean;
  createdAt?: bigint;
  /** Predicates are base64 ClaimPredicate XDR or Horizon predicate JSON. */
  claimants: { destination: string; predicate: unknown }[];
}

export interface BalanceReport {
  id?: string;
  stuck: boolean;
  hasReclaimFallback: boolean;
  claimants: { destination: string; status: PredicateStatus | 'malformed' }[];
  findings: ClaimableFinding[];
  ok: boolean;
}

export interface SponsorAuditOptions extends HorizonOptions {
  now?: bigint;
  /** Accounts, besides the sponsor, that count as anchor-controlled reclaim claimants. */
  anchorAccounts?: string[];
  maxPages?: number;
}

export interface SponsorReport {
  sponsors: string[];
  balancesChecked: number;
  balances: BalanceReport[];
  findings: ClaimableFinding[];
  ok: boolean;
}

function isOk(findings: ClaimableFinding[]): boolean {
  return findings.every((finding) => finding.severity !== 'high');
}

function currentTime(): bigint {
  return BigInt(Math.floor(Date.now() / 1000));
}

function pair(type: 'and' | 'or', children: PredicateNode[]): PredicateNode {
  if (children.length !== 2) {
    throw new Error(`"${type}" predicates need exactly two operands, got ${children.length}`);
  }
  return { type, children };
}

function time(value: bigint): string {
  if (value < 0n || value > MAX_TIME) throw new Error(`Predicate time ${value} is out of range`);
  return value.toString();
}

function fromXdr(predicate: xdr.ClaimPredicate): PredicateNode {
  switch (predicate.switch().name) {
    case 'claimPredicateAnd':
      return pair('and', predicate.andPredicates().map(fromXdr));
    case 'claimPredicateOr':
      return pair('or', predicate.orPredicates().map(fromXdr));
    case 'claimPredicateNot': {
      const child = predicate.notPredicate();
      if (!child) throw new Error('"not" predicate has no operand');
      return { type: 'not', child: fromXdr(child) };
    }
    case 'claimPredicateBeforeAbsoluteTime':
      return {
        type: 'beforeAbsoluteTime',
        time: time(BigInt(predicate.absBefore().toString())),
      };
    case 'claimPredicateBeforeRelativeTime':
      return {
        type: 'beforeRelativeTime',
        seconds: time(BigInt(predicate.relBefore().toString())),
      };
    default:
      return { type: 'always' };
  }
}

export function decodePredicateXdr(base64: string): PredicateNode {
  let predicate: xdr.ClaimPredicate;
  try {
    predicate = xdr.ClaimPredicate.fromXDR(base64.trim(), 'base64');
  } catch (error) {
    throw new Error('Invalid ClaimPredicate XDR', { cause: error });
  }
  return fromXdr(predicate);
}

export function decodeHorizonPredicate(value: unknown): PredicateNode {
  const json = (typeof value === 'object' && value !== null ? value : {}) as JsonRecord;
  if (json.unconditional === true) return { type: 'always' };
  if (Array.isArray(json.and)) return pair('and', json.and.map(decodeHorizonPredicate));
  if (Array.isArray(json.or)) return pair('or', json.or.map(decodeHorizonPredicate));
  if (json.not !== undefined) return { type: 'not', child: decodeHorizonPredicate(json.not) };
  // The epoch form is preferred: ISO strings for far-future int64 times do not parse.
  if (json.abs_before_epoch !== undefined) {
    return { type: 'beforeAbsoluteTime', time: time(BigInt(String(json.abs_before_epoch))) };
  }
  if (json.abs_before !== undefined) {
    const millis = Date.parse(String(json.abs_before));
    if (Number.isNaN(millis)) throw new Error(`Invalid abs_before "${String(json.abs_before)}"`);
    return { type: 'beforeAbsoluteTime', time: time(BigInt(Math.floor(millis / 1000))) };
  }
  if (json.rel_before !== undefined) {
    return { type: 'beforeRelativeTime', seconds: time(BigInt(String(json.rel_before))) };
  }
  throw new Error('Unrecognized Horizon predicate');
}

/** Pushes negations down to the time bounds with De Morgan's laws. */
export function normalizePredicate(node: PredicateNode, negate = false): PredicateNode {
  switch (node.type) {
    case 'not':
      return normalizePredicate(node.child, !negate);
    case 'and':
    case 'or': {
      const flipped = node.type === 'and' ? 'or' : 'and';
      return {
        type: negate ? flipped : node.type,
        children: node.children.map((child) => normalizePredicate(child, negate)),
      };
    }
    case 'always':
      return { type: negate ? 'never' : 'always' };
    case 'never':
      return { type: negate ? 'always' : 'never' };
    default:
      return negate ? { type: 'not', child: node } : node;
  }
}

export function predicateDepth(node: PredicateNode): number {
  if (node.type === 'not') return 1 + predicateDepth(node.child);
  if (node.type === 'and' || node.type === 'or') {
    return 1 + Math.max(...node.children.map(predicateDepth));
  }
  return 1;
}

export function intersectIntervals(a: TimeInterval[], b: TimeInterval[]): TimeInterval[] {
  const result: TimeInterval[] = [];
  for (const left of a) {
    for (const right of b) {
      const start = left.start > right.start ? left.start : right.start;
      const end = left.end < right.end ? left.end : right.end;
      if (start <= end) result.push({ start, end });
    }
  }
  return result;
}

export function complementIntervals(intervals: TimeInterval[]): TimeInterval[] {
  const result: TimeInterval[] = [];
  let next = 0n;
  for (const { start, end } of intervals) {
    if (start > next) result.push({ start: next, end: start - 1n });
    next = end + 1n;
  }
  if (next <= MAX_TIME) result.push({ start: next, end: MAX_TIME });
  return result;
}

export function unionIntervals(a: TimeInterval[], b: TimeInterval[]): TimeInterval[] {
  return complementIntervals(intersectIntervals(complementIntervals(a), complementIntervals(b)));
}

function before(limit: bigint): TimeInterval[] {
  return limit === 0n ? [] : [{ start: 0n, end: limit - 1n }];
}

/** Reduces a predicate to the sorted, disjoint close times at which it holds. */
export function solvePredicate(node: PredicateNode, createdAt: bigint): TimeInterval[] {
  switch (node.type) {
    case 'always':
      return [{ start: 0n, end: MAX_TIME }];
    case 'never':
      return [];
    case 'and':
      return node.children
        .map((child) => solvePredicate(child, createdAt))
        .reduce(intersectIntervals);
    case 'or':
      return node.children.map((child) => solvePredicate(child, createdAt)).reduce(unionIntervals);
    case 'not':
      return complementIntervals(solvePredicate(node.child, createdAt));
    case 'beforeAbsoluteTime':
      return before(BigInt(node.time));
    case 'beforeRelativeTime': {
      const seconds = BigInt(node.seconds);
      if (seconds === 0n) return [];
      // stellar-core saturates at int64 max when it resolves relative times.
      const limit = createdAt + seconds;
      return before(limit > MAX_TIME ? MAX_TIME : limit);
    }
  }
}

export class ClaimPredicateSolver {
  /** Audits one predicate given as base64 XDR or Horizon JSON. */
  audit(predicate: unknown, options: SolveOptions = {}): PredicateReport {
    const now = options.now ?? currentTime();
    const node =
      typeof predicate === 'string'
        ? decodePredicateXdr(predicate)
        : decodeHorizonPredicate(predicate);
    const all = solvePredicate(node, options.createdAt ?? now);
    const future = intersectIntervals(all, [{ start: now, end: MAX_TIME }]);
    const findings: ClaimableFinding[] = [];
    let status: PredicateStatus;
    if (all.length === 0) {
      status = 'unsatisfiable';
      findings.push({
        code: 'UNSATISFIABLE_PREDICATE',
        severity: 'high',
        message: 'Predicate is contradictory: no close time can ever satisfy it',
      });
    } else if (future.length === 0) {
      status = 'expired';
      findings.push({
        code: 'EXPIRED_PREDICATE',
        severity: 'high',
        message: `Last claim window closed at ${(all[all.length - 1] as TimeInterval).end}`,
      });
    } else {
      status = (future[0] as TimeInterval).start === now ? 'claimable' : 'pending';
    }
    const depth = predicateDepth(node);
    if (depth > MAX_PREDICATE_DEPTH) {
      findings.push({
        code: 'MALFORMED_PREDICATE',
        severity: 'high',
        message: `Predicate depth ${depth} exceeds the protocol limit of ${MAX_PREDICATE_DEPTH}`,
      });
    }
    return {
      status,
      predicate: normalizePredicate(node),
      windows: future.map(({ start, end }) => ({ start: `${start}`, end: `${end}` })),
      findings,
      ok: isOk(findings),
    };
  }

  /** Audits every claimant of a balance, plus whether the anchor can recover the funds. */
  auditBalance(
    balance: ClaimableBalanceTemplate,
    options: { now?: bigint; anchorAccounts?: string[] } = {},
  ): BalanceReport {
    const now = options.now ?? currentTime();
    const anchors = new Set([...(options.anchorAccounts ?? []), balance.sponsor]);
    const id = balance.id !== undefined ? { balanceId: balance.id } : {};
    const findings: ClaimableFinding[] = [];
    const claimants: BalanceReport['claimants'] = [];
    let open = 0;
    let malformed = 0;
    let hasReclaimFallback = balance.clawbackEnabled === true;

    for (const { destination, predicate } of balance.claimants) {
      try {
        const report = this.audit(predicate, { now, createdAt: balance.createdAt ?? now });
        claimants.push({ destination, status: report.status });
        // One dead claimant is only fatal when nobody else can claim; that case is reported below.
        findings.push(
          ...report.findings.map((finding) => ({
            ...finding,
            ...id,
            claimant: destination,
            severity:
              finding.code === 'MALFORMED_PREDICATE' ? finding.severity : ('medium' as const),
          })),
        );
        if (report.windows.length > 0) open++;
        const last = report.windows[report.windows.length - 1];
        if (anchors.has(destination) && last?.end === MAX_TIME.toString()) {
          hasReclaimFallback = true;
        }
      } catch (error) {
        malformed++;
        claimants.push({ destination, status: 'malformed' });
        findings.push({
          code: 'MALFORMED_PREDICATE',
          severity: 'high',
          message: (error as Error).message,
          claimant: destination,
          ...id,
        });
      }
    }

    // An undecodable predicate proves nothing, so it never counts as a deadlock.
    const stuck = open === 0 && malformed === 0;
    if (stuck) {
      findings.push({
        code: 'UNCLAIMABLE_FUNDS',
        severity: 'high',
        message: balance.clawbackEnabled
          ? 'No claimant can ever claim this balance; only an issuer clawback can recover it'
          : 'No claimant can ever claim this balance; the funds are permanently locked',
        ...id,
      });
    }
    if (!hasReclaimFallback) {
      findings.push({
        code: 'MISSING_RECLAIM_FALLBACK',
        severity: 'medium',
        message:
          'No anchor account has an open-ended claim window and the balance is not clawback-enabled',
        ...id,
      });
    }
    return {
      ...(balance.id !== undefined ? { id: balance.id } : {}),
      stuck,
      hasReclaimFallback,
      claimants,
      findings,
      ok: isOk(findings),
    };
  }

  /** Audits live balances sponsored by the given accounts. */
  async auditSponsors(
    sponsors: string[],
    options: SponsorAuditOptions = {},
  ): Promise<SponsorReport> {
    const unique = [...new Set(sponsors)];
    const invalid = unique.find((sponsor) => !StrKey.isValidEd25519PublicKey(sponsor));
    if (invalid !== undefined) throw new Error(`Invalid sponsor account "${invalid}"`);
    const now = options.now ?? currentTime();
    const anchorAccounts = [...unique, ...(options.anchorAccounts ?? [])];
    const balances: BalanceReport[] = [];
    const findings: ClaimableFinding[] = [];
    for (const sponsor of unique) {
      const { records, truncated } = await horizonCollect(
        `/claimable_balances?sponsor=${sponsor}`,
        options,
        options.maxPages ?? 10,
      );
      if (truncated) {
        findings.push({
          code: 'RESULTS_TRUNCATED',
          severity: 'low',
          message: `Only the first ${records.length} balances of ${sponsor} were checked`,
        });
      }
      for (const record of records) {
        const created = Date.parse(String(record.last_modified_time));
        const report = this.auditBalance(
          {
            id: String(record.id),
            sponsor,
            clawbackEnabled: (record.flags as JsonRecord | undefined)?.clawback_enabled === true,
            ...(Number.isNaN(created) ? {} : { createdAt: BigInt(Math.floor(created / 1000)) }),
            claimants: record.claimants as ClaimableBalanceTemplate['claimants'],
          },
          { now, anchorAccounts },
        );
        balances.push(report);
        findings.push(...report.findings);
      }
    }
    return {
      sponsors: unique,
      balancesChecked: balances.length,
      balances,
      findings,
      ok: isOk(findings),
    };
  }
}

/**
 * `BumpSequenceOp` forward-monotonicity and pre-signed-transaction invalidation analyzer.
 *
 * Anchors use `BumpSequenceOp` to invalidate compromised or superseded off-chain pre-signed
 * transactions: channel accounts, escrow releases, batch withdrawal queues. A wrong `bumpTo`
 * either leaves the targeted envelopes valid, or jumps past a sequence window that dependent
 * payment channels still need, or, at the extreme, exhausts the account's 64-bit sequence
 * space for good. This module shows the effect before anyone signs.
 *
 * Every sequence number here is a `bigint`. A 64-bit sequence does not fit a JavaScript
 * `number` (it stops being exact above 2^53), and a silent rounding of `bumpTo` would be
 * exactly the kind of error this tool exists to catch. Inputs are parsed from decimal strings
 * and never pass through `Number`.
 *
 * Network semantics used:
 *
 * - A transaction with sequence `S` is valid when the account's sequence is `S - 1` (or, with a
 *   `minSeqNum` precondition, when `minSeqNum <= accountSeq < S`). Applying it sets the
 *   account's sequence to `S`.
 * - `BumpSequenceOp` runs inside such a transaction, whose own sequence is `current + 1`. It
 *   raises the account's sequence to `bumpTo` only when `bumpTo` is higher than the value the
 *   account has by then; otherwise it succeeds and changes nothing.
 * - So after the bump the account's sequence is `after = max(bumpTo, current + 1)`.
 * - An envelope with `S <= after` can never apply again; `S == after` is the exact boundary;
 *   `S > after` stays queued and becomes valid when the sequences before it have been used.
 */
import { Networks, StrKey, TransactionBuilder, MuxedAccount } from '@stellar/stellar-base';

export const INT64_MAX = 9223372036854775807n;

/**
 * Default warning distance from `INT64_MAX`: 2^40, about 1.1 trillion transactions. A channel
 * account submitting 1,000 transactions a second would take about 35 years to use it up, so a
 * bump that leaves less than this is a bump nobody should make by accident.
 */
export const DEFAULT_WARN_HEADROOM = 1n << 40n;

export type BumpEffect = 'forward' | 'no-op' | 'backward';
export type EnvelopeClass = 'invalidated' | 'preserved' | 'exact-boundary';
export type FindingSeverity = 'error' | 'warning' | 'info';

export interface EnvelopeInput {
  /** Label shown in the report, for example the file name. */
  id: string;
  /** Base64 `TransactionEnvelope` XDR. */
  xdr: string;
}

export interface BumpInput {
  currentSeq: bigint | string;
  bumpTo: bigint | string;
  /** The account being bumped. Envelopes from other sources are left out of the table. */
  account?: string;
  envelopes?: EnvelopeInput[];
  networkPassphrase?: string;
  /** Distance from `INT64_MAX` below which the bump is flagged. */
  warnHeadroom?: bigint;
}

export interface EnvelopeImpact {
  id: string;
  /** Transaction hash for the given network passphrase. */
  hash: string;
  account: string;
  /** The envelope's sequence number. */
  sequence: string;
  minSeqNum?: string;
  classification: EnvelopeClass;
  /** Whether the envelope could be submitted immediately after the bump. */
  applicableNow: boolean;
  reason: string;
}

export interface BumpFinding {
  id: string;
  severity: FindingSeverity;
  message: string;
}

export interface BumpReport {
  currentSeq: string;
  bumpTo: string;
  /** The account's sequence once the transaction carrying the bump has been applied. */
  sequenceAfter: string;
  effect: BumpEffect;
  /** `INT64_MAX - bumpTo`, or `null` when `bumpTo` is not a valid sequence. */
  headroom: string | null;
  findings: BumpFinding[];
  impacts: EnvelopeImpact[];
  /** Envelopes that were left out, with the reason. */
  ignored: { id: string; reason: string }[];
  summary: {
    invalidated: number;
    exactBoundary: number;
    preserved: number;
    ignored: number;
  };
  /** `false` when any finding is an error. */
  ok: boolean;
}

/**
 * Parses a decimal 64-bit sequence number. Rejects signs, hex, exponents, fractions and
 * anything over `INT64_MAX`, so a typo cannot turn into a different number.
 */
export function parseSequence(label: string, value: bigint | string): bigint {
  if (typeof value === 'bigint') {
    if (value < 0n || value > INT64_MAX) {
      throw new RangeError(`${label} must be between 0 and ${INT64_MAX}`);
    }
    return value;
  }
  if (!/^\d+$/.test(value)) {
    throw new TypeError(`${label} must be a plain decimal integer, got "${value}"`);
  }
  const parsed = BigInt(value);
  if (parsed > INT64_MAX) throw new RangeError(`${label} is larger than ${INT64_MAX} (int64 max)`);
  return parsed;
}

function baseAccount(address: string): string {
  return address.startsWith('M')
    ? MuxedAccount.fromAddress(address, '0').baseAccount().accountId()
    : address;
}

interface ParsedEnvelope {
  id: string;
  hash: string;
  account: string;
  sequence: bigint;
  minSeqNum?: bigint;
  ageOrGap: boolean;
}

function parseEnvelope(input: EnvelopeInput, networkPassphrase: string): ParsedEnvelope {
  const parsed = TransactionBuilder.fromXDR(input.xdr, networkPassphrase);
  const tx = 'innerTransaction' in parsed ? parsed.innerTransaction : parsed;
  const minSeq = tx.minAccountSequence;
  return {
    id: input.id,
    hash: tx.hash().toString('hex'),
    account: baseAccount(tx.source),
    sequence: BigInt(tx.sequence),
    ...(minSeq !== undefined && minSeq !== '0' ? { minSeqNum: BigInt(minSeq) } : {}),
    ageOrGap:
      (tx.minAccountSequenceAge !== undefined && String(tx.minAccountSequenceAge) !== '0') ||
      (tx.minAccountSequenceLedgerGap !== undefined && tx.minAccountSequenceLedgerGap !== 0),
  };
}

/** Classifies one envelope against the account's sequence after the bump. */
export function classifyEnvelope(
  envelope: { sequence: bigint; minSeqNum?: bigint; ageOrGap?: boolean },
  after: bigint,
): { classification: EnvelopeClass; applicableNow: boolean; reason: string } {
  const { sequence, minSeqNum } = envelope;
  if (sequence < after) {
    return {
      classification: 'invalidated',
      applicableNow: false,
      reason: `its sequence ${sequence} is below the account's sequence ${after} after the bump, so it can never apply`,
    };
  }
  if (sequence === after) {
    return {
      classification: 'exact-boundary',
      applicableNow: false,
      reason: `its sequence ${sequence} equals the account's sequence after the bump. It needs the account to be at ${sequence - 1n}, so it is invalidated, by exactly one`,
    };
  }
  const applicableNow =
    minSeqNum !== undefined ? minSeqNum <= after && after < sequence : sequence === after + 1n;
  const extra =
    envelope.ageOrGap === true
      ? ' It also carries a minSeqAge or minSeqLedgerGap precondition, which is not evaluated here.'
      : '';
  return {
    classification: 'preserved',
    applicableNow,
    reason: applicableNow
      ? `its sequence ${sequence} is the next one valid after the bump${minSeqNum !== undefined ? ' (through its minSeqNum precondition)' : ''}; it stays submittable.${extra}`
      : `its sequence ${sequence} is ${sequence - after - 1n} above the first sequence valid after the bump, so it stays queued until the sequences before it are used.${extra}`,
  };
}

/**
 * Analyzes a `BumpSequenceOp`: how the operation itself behaves, whether it is safe at the
 * top of the 64-bit range, and which of the given pre-signed envelopes it invalidates.
 *
 * @throws when a sequence number is malformed or the envelopes belong to several accounts
 *   and `account` was not given.
 */
export function analyzeBumpSequence(input: BumpInput): BumpReport {
  const current = parseSequence('current sequence', input.currentSeq);
  const bumpTo = parseSequence('bumpTo', input.bumpTo);
  const passphrase = input.networkPassphrase ?? Networks.PUBLIC;
  const warnHeadroom = input.warnHeadroom ?? DEFAULT_WARN_HEADROOM;
  const findings: BumpFinding[] = [];

  const effect: BumpEffect =
    bumpTo > current + 1n ? 'forward' : bumpTo < current ? 'backward' : 'no-op';
  const after = bumpTo > current + 1n ? bumpTo : current + 1n;

  if (effect === 'backward') {
    findings.push({
      id: 'backward-bump',
      severity: 'error',
      message: `bumpTo ${bumpTo} is below the current sequence ${current}. The operation succeeds but changes nothing, so no envelope is invalidated`,
    });
  } else if (effect === 'no-op') {
    findings.push({
      id: 'no-op-bump',
      severity: 'error',
      message:
        bumpTo === current
          ? `bumpTo ${bumpTo} equals the current sequence. The operation succeeds but changes nothing`
          : `bumpTo ${bumpTo} equals the sequence of the transaction that carries the operation (${current} + 1), so it changes nothing`,
    });
  }

  const headroom = INT64_MAX - bumpTo;
  if (headroom === 0n) {
    findings.push({
      id: 'int64-exhausted',
      severity: 'error',
      message: `bumpTo is INT64_MAX (${INT64_MAX}). The next transaction would need sequence ${INT64_MAX + 1n}, which does not exist: the account could never submit another transaction`,
    });
  } else if (headroom < warnHeadroom) {
    findings.push({
      id: 'int64-near-exhaustion',
      severity: 'warning',
      message: `bumpTo leaves only ${headroom} sequence numbers before INT64_MAX (${INT64_MAX}); once they are used the account's sequence space is exhausted for good`,
    });
  }

  // ---- envelopes ----
  const ignored: { id: string; reason: string }[] = [];
  const parsed: ParsedEnvelope[] = [];
  for (const envelope of input.envelopes ?? []) {
    try {
      parsed.push(parseEnvelope(envelope, passphrase));
    } catch (error) {
      findings.push({
        id: 'envelope-unreadable',
        severity: 'error',
        message: `${envelope.id} is not a readable transaction envelope for this network: ${(error as Error).message}`,
      });
      ignored.push({ id: envelope.id, reason: 'not a readable transaction envelope' });
    }
  }

  let account = input.account;
  if (account !== undefined) {
    if (!StrKey.isValidEd25519PublicKey(account)) {
      throw new TypeError(`account "${account}" is not a valid G... account id`);
    }
  } else {
    const sources = [...new Set(parsed.map((p) => p.account))].sort();
    if (sources.length > 1) {
      throw new Error(
        `the envelopes belong to ${sources.length} different source accounts (${sources.join(', ')}); pass the account being bumped`,
      );
    }
    account = sources[0];
  }

  const impacts: EnvelopeImpact[] = [];
  for (const p of parsed) {
    if (account !== undefined && p.account !== account) {
      ignored.push({ id: p.id, reason: `source account ${p.account} is not ${account}` });
      continue;
    }
    const result = classifyEnvelope(p, after);
    impacts.push({
      id: p.id,
      hash: p.hash,
      account: p.account,
      sequence: p.sequence.toString(),
      ...(p.minSeqNum !== undefined ? { minSeqNum: p.minSeqNum.toString() } : {}),
      ...result,
    });
  }
  impacts.sort(
    (a, b) => compareBig(BigInt(a.sequence), BigInt(b.sequence)) || a.id.localeCompare(b.id),
  );

  const exact = impacts.filter((i) => i.classification === 'exact-boundary');
  if (exact.length > 0) {
    findings.push({
      id: 'exact-boundary',
      severity: 'warning',
      message: `${exact.length} envelope(s) sit exactly on the boundary (sequence ${after}) and are invalidated; check that is intended: ${exact.map((e) => e.id).join(', ')}`,
    });
  }

  const preserved = impacts.filter((i) => i.classification === 'preserved');
  const lowest = preserved[0];
  if (lowest !== undefined && !preserved.some((p) => p.applicableNow)) {
    const gap = BigInt(lowest.sequence) - after - 1n;
    findings.push({
      id: 'queue-gap',
      severity: 'warning',
      message: `the lowest preserved envelope (${lowest.id}) has sequence ${lowest.sequence}, ${gap} above the first sequence valid after the bump (${after + 1n}). Nothing in the queue can be submitted until those ${gap} sequence(s) are used or a transaction with a minSeqNum precondition bridges them`,
    });
  }
  if (
    effect === 'forward' &&
    impacts.length > 0 &&
    impacts.every((i) => i.classification === 'preserved')
  ) {
    findings.push({
      id: 'nothing-invalidated',
      severity: 'info',
      message: 'the bump invalidates none of the given envelopes',
    });
  }

  return {
    currentSeq: current.toString(),
    bumpTo: bumpTo.toString(),
    sequenceAfter: after.toString(),
    effect,
    headroom: headroom.toString(),
    findings,
    impacts,
    ignored,
    summary: {
      invalidated: impacts.filter((i) => i.classification === 'invalidated').length,
      exactBoundary: exact.length,
      preserved: preserved.length,
      ignored: ignored.length,
    },
    ok: findings.every((f) => f.severity !== 'error'),
  };
}

function compareBig(a: bigint, b: bigint): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

/**
 * Reads envelopes from a file's text: a JSON array of base64 strings (or of `{ xdr, id? }`
 * objects), or plain text with one base64 envelope per line (`#` starts a comment).
 */
export function parseEnvelopeFile(path: string, text: string): EnvelopeInput[] {
  const trimmed = text.trim();
  if (trimmed === '') return [];
  if (trimmed.startsWith('[')) {
    const raw = JSON.parse(trimmed) as unknown[];
    return raw.map((item, index) => {
      if (typeof item === 'string') return { id: `${path}#${index + 1}`, xdr: item };
      if (
        typeof item === 'object' &&
        item !== null &&
        typeof (item as { xdr?: unknown }).xdr === 'string'
      ) {
        const { xdr, id } = item as { xdr: string; id?: unknown };
        return { id: typeof id === 'string' ? id : `${path}#${index + 1}`, xdr };
      }
      throw new Error(`${path}: item ${index + 1} is not a base64 string or an object with "xdr"`);
    });
  }
  const lines = trimmed
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => l !== '' && !l.startsWith('#'));
  return lines.map((xdr, index) => ({
    id: lines.length === 1 ? path : `${path}#${index + 1}`,
    xdr,
  }));
}

function row(cells: string[], widths: number[]): string {
  return `  ${cells.map((c, i) => c.padEnd(widths[i] as number)).join('  ')}`.trimEnd();
}

/** Plain-text report: the operation's effect, findings, then the impact table. */
export function renderBumpReport(report: BumpReport): string {
  const lines: string[] = [];
  lines.push(`BumpSequence analysis: ${report.currentSeq} -> bumpTo ${report.bumpTo}`);
  lines.push(`  effect:          ${report.effect}`);
  lines.push(`  sequence after:  ${report.sequenceAfter}`);
  lines.push(`  int64 headroom:  ${report.headroom}`);
  lines.push('');
  if (report.findings.length > 0) {
    lines.push('Findings:');
    for (const f of report.findings) lines.push(`  - [${f.severity}] ${f.message}`);
    lines.push('');
  }
  if (report.impacts.length > 0) {
    lines.push('Envelope impact:');
    const header = ['sequence', 'result', 'now', 'envelope'];
    const rows = report.impacts.map((i) => [
      i.sequence,
      i.classification,
      i.applicableNow ? 'yes' : 'no',
      i.id,
    ]);
    const widths = header.map((h, c) =>
      Math.max(h.length, ...rows.map((r) => (r[c] as string).length)),
    );
    lines.push(row(header, widths));
    for (const r of rows) lines.push(row(r, widths));
    lines.push('');
    lines.push(
      `  ${report.summary.invalidated} invalidated, ${report.summary.exactBoundary} on the exact boundary, ${report.summary.preserved} preserved`,
    );
    lines.push('');
  }
  for (const i of report.ignored) lines.push(`Ignored ${i.id}: ${i.reason}`);
  return `${lines.join('\n').trimEnd()}\n`;
}

/** Network names accepted wherever a network passphrase is. */
export function resolveNetworkPassphrase(value: string): string {
  switch (value) {
    case 'public':
    case 'mainnet':
      return Networks.PUBLIC;
    case 'testnet':
      return Networks.TESTNET;
    case 'futurenet':
      return Networks.FUTURENET;
    default:
      return value;
  }
}

export interface BumpAnalyzerOptions {
  networkPassphrase?: string;
  warnHeadroom?: bigint;
}

/** Analyzes a `BumpSequenceOp` before it is signed. See {@link analyzeBumpSequence}. */
export class BumpSequenceAnalyzer {
  constructor(private readonly defaults: BumpAnalyzerOptions = {}) {}

  analyze(input: BumpInput): BumpReport {
    return analyzeBumpSequence({ ...this.defaults, ...input });
  }

  render(report: BumpReport): string {
    return renderBumpReport(report);
  }
}

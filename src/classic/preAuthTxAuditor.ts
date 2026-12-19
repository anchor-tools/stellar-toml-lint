/**
 * `PreAuthTx` (`T...`) signer lifecycle and sequence-invalidation auditor.
 *
 * A `PreAuthTx` signer authorises one exact transaction hash and nothing else.
 * If the source account's sequence number passes the pre-signed transaction's
 * sequence number, or the transaction's time bounds expire, the signer can
 * never authorise anything again but still holds a signer sub-entry and its
 * base reserve. This auditor matches every `T...` signer of an account against
 * pre-signed envelopes (offline, or read from a directory), classifies each
 * signer, reports the reserve locked by dead signers, and recommends the
 * `SetOptionsOp` that removes them.
 *
 * Network semantics used:
 *
 * - A transaction with sequence `S` can apply when the account's sequence is
 *   `S - 1` (or, with a `minSeqNum` precondition, when `minSeqNum <= accountSeq < S`).
 * - A `PreAuthTx` key is the StrKey encoding (`T...`) of the transaction hash
 *   for a specific network passphrase. The same envelope has a different hash
 *   on another network, so a network mismatch shows up as an unmatched signer.
 */
import { Networks, StrKey, TransactionBuilder } from '@stellar/stellar-base';

/** Base reserve per signer sub-entry, in XLM. Stellar's base reserve is 0.5 XLM. */
export const DEFAULT_BASE_RESERVE_XLM = 0.5;

/** Other networks an envelope is checked against to diagnose a network mismatch. */
const KNOWN_NETWORKS: readonly { name: string; passphrase: string }[] = [
  { name: 'public', passphrase: Networks.PUBLIC },
  { name: 'testnet', passphrase: Networks.TESTNET },
  { name: 'futurenet', passphrase: Networks.FUTURENET },
];

export type PreAuthStatus =
  | 'valid'
  | 'queued'
  | 'not-yet-valid'
  | 'invalidated'
  | 'expired'
  | 'orphaned'
  | 'wrong-network'
  | 'wrong-account'
  | 'invalid-key';

export interface PreAuthSignerInput {
  key: string;
  weight: number;
  type?: string;
}

export interface PreAuthAccountSnapshot {
  account_id: string;
  sequence: string | number;
  signers?: PreAuthSignerInput[];
  /** Other signers (master key and non-preauth) are ignored by this audit. */
  thresholds?: { low_threshold?: number; med_threshold?: number; high_threshold?: number };
}

export interface PreSignedEnvelopeInput {
  id?: string;
  xdr: string;
}

export interface PreAuthAuditInput {
  account: PreAuthAccountSnapshot;
  /** Pre-signed transaction envelopes to match against the `T...` signers. */
  envelopes?: PreSignedEnvelopeInput[];
  networkPassphrase?: string;
  /** Current ledger time in Unix seconds; defaults to the wall clock. */
  now?: number;
  baseReserveXlm?: number;
}

export interface PreAuthSignerReport {
  key: string;
  weight: number;
  status: PreAuthStatus;
  /** Transaction hash the signer authorises, hex encoded. */
  hashHex?: string;
  /** Matched envelope id, when one was found. */
  envelopeId?: string;
  sequence?: string;
  maxTime?: string;
  /** Whether the signer is dead state that can never authorise a transaction. */
  dead: boolean;
  message: string;
  findingSeverity: 'error' | 'warning' | 'info';
}

export interface PreAuthCleanupStep {
  operation: 'SetOptions';
  description: string;
  signer: { preAuthTx: string; weight: 0 };
  removes: string;
}

export interface PreAuthAuditReport {
  account: string;
  sequence: string;
  networkPassphrase: string;
  signers: PreAuthSignerReport[];
  /** Signers that are still usable or queued for a future sequence. */
  live: number;
  /** Signers that can never authorise a transaction again. */
  dead: number;
  /** XLM locked as reserve by dead `PreAuthTx` signers. */
  lockedReserveXlm: number;
  cleanup: PreAuthCleanupStep[];
  ok: boolean;
}

interface ParsedEnvelope {
  id: string;
  account: string;
  sequence: bigint;
  minSeqNum?: bigint;
  minTime: bigint;
  maxTime: bigint;
  hashByNetwork: Map<string, string>;
}

function parseEnvelope(
  input: PreSignedEnvelopeInput,
  id: string,
  passphrase: string,
): ParsedEnvelope {
  const parsed = TransactionBuilder.fromXDR(input.xdr, passphrase);
  const tx = 'innerTransaction' in parsed ? parsed.innerTransaction : parsed;
  const bounds = tx.timeBounds;
  const minTime = BigInt(bounds?.minTime ?? '0');
  const maxTime = BigInt(bounds?.maxTime ?? '0');
  const minSeq = tx.minAccountSequence;
  const hashByNetwork = new Map<string, string>();
  const networks = new Set<string>([passphrase, ...KNOWN_NETWORKS.map((n) => n.passphrase)]);
  for (const network of networks) {
    const forNetwork = TransactionBuilder.fromXDR(input.xdr, network);
    const networkTx = 'innerTransaction' in forNetwork ? forNetwork.innerTransaction : forNetwork;
    hashByNetwork.set(network, networkTx.hash().toString('hex'));
  }
  return {
    id,
    account: tx.source,
    sequence: BigInt(tx.sequence),
    ...(minSeq !== undefined && minSeq !== '0' ? { minSeqNum: BigInt(minSeq) } : {}),
    minTime,
    maxTime,
    hashByNetwork,
  };
}

function networkName(passphrase: string): string {
  return KNOWN_NETWORKS.find((n) => n.passphrase === passphrase)?.name ?? passphrase;
}

function decodePreAuthKey(key: string): Buffer | undefined {
  try {
    return StrKey.decodePreAuthTx(key);
  } catch {
    return undefined;
  }
}

/**
 * Classifies how a matched envelope relates to the account's current sequence
 * and ledger time.
 */
export function classifyPreAuthEnvelope(
  envelope: { sequence: bigint; minSeqNum?: bigint; minTime: bigint; maxTime: bigint },
  accountSequence: bigint,
  now: bigint,
): { status: PreAuthStatus; dead: boolean; message: string } {
  if (envelope.sequence <= accountSequence) {
    return {
      status: 'invalidated',
      dead: true,
      message: `Transaction sequence ${envelope.sequence} is at or below the account sequence ${accountSequence}, so the PreAuthTx signer can never apply`,
    };
  }
  const applicableNow =
    envelope.minSeqNum !== undefined
      ? envelope.minSeqNum <= accountSequence && accountSequence < envelope.sequence
      : envelope.sequence === accountSequence + 1n;
  if (envelope.maxTime !== 0n && envelope.maxTime < now) {
    return {
      status: 'expired',
      dead: true,
      message: `Transaction time bounds expired at ${envelope.maxTime} (ledger time ${now})`,
    };
  }
  if (envelope.minTime !== 0n && envelope.minTime > now) {
    return {
      status: 'not-yet-valid',
      dead: false,
      message: `Transaction is not valid before ${envelope.minTime} (ledger time ${now})`,
    };
  }
  if (!applicableNow) {
    return {
      status: 'queued',
      dead: false,
      message: `Transaction waits for account sequence ${envelope.sequence - 1n}; the account is at ${accountSequence}`,
    };
  }
  return {
    status: 'valid',
    dead: false,
    message: `Transaction is executable now at account sequence ${accountSequence}`,
  };
}

/** Audits every `T...` signer of an account against the supplied envelopes. */
export function auditPreAuthTxSigners(input: PreAuthAuditInput): PreAuthAuditReport {
  const account = input.account;
  if (!StrKey.isValidEd25519PublicKey(account.account_id)) {
    throw new TypeError(`account_id "${account.account_id}" is not a valid G... account id`);
  }
  let accountSequence: bigint;
  try {
    accountSequence = BigInt(account.sequence);
  } catch {
    throw new TypeError(`account sequence "${String(account.sequence)}" is not an integer`);
  }
  const passphrase = input.networkPassphrase ?? Networks.PUBLIC;
  const now = BigInt(input.now ?? Math.floor(Date.now() / 1000));
  const baseReserve = input.baseReserveXlm ?? DEFAULT_BASE_RESERVE_XLM;

  const parsedEnvelopes: ParsedEnvelope[] = [];
  const unreadable: string[] = [];
  for (const [index, envelope] of (input.envelopes ?? []).entries()) {
    const id = envelope.id ?? `envelope#${index + 1}`;
    try {
      parsedEnvelopes.push(parseEnvelope(envelope, id, passphrase));
    } catch (error) {
      unreadable.push(`${id}: ${(error as Error).message}`);
    }
  }

  const signers = (account.signers ?? []).filter(
    (signer) => signer.key.startsWith('T') || signer.type === 'preauth_tx',
  );
  const reports: PreAuthSignerReport[] = [];

  for (const signer of signers) {
    const decoded = decodePreAuthKey(signer.key);
    if (decoded === undefined || decoded.length !== 32) {
      reports.push({
        key: signer.key,
        weight: signer.weight,
        status: 'invalid-key',
        dead: true,
        message: 'Signer key is not a valid T... PreAuthTx StrKey',
        findingSeverity: 'error',
      });
      continue;
    }
    const hashHex = decoded.toString('hex');
    const match = parsedEnvelopes.find((env) => env.hashByNetwork.get(passphrase) === hashHex);
    if (match === undefined) {
      const otherNetwork = KNOWN_NETWORKS.find(
        (network) =>
          network.passphrase !== passphrase &&
          parsedEnvelopes.some((env) => env.hashByNetwork.get(network.passphrase) === hashHex),
      );
      if (otherNetwork !== undefined) {
        reports.push({
          key: signer.key,
          weight: signer.weight,
          status: 'wrong-network',
          hashHex,
          dead: true,
          message: `Matched an envelope hashed for ${otherNetwork.name}, not ${networkName(passphrase)}; the signer cannot authorise it on this network`,
          findingSeverity: 'error',
        });
      } else {
        reports.push({
          key: signer.key,
          weight: signer.weight,
          status: 'orphaned',
          hashHex,
          dead: true,
          message:
            'No supplied pre-signed transaction hashes to this signer; it authorises a transaction that is unknown or already unreachable',
          findingSeverity: 'warning',
        });
      }
      continue;
    }
    if (match.account !== account.account_id) {
      reports.push({
        key: signer.key,
        weight: signer.weight,
        status: 'wrong-account',
        hashHex,
        envelopeId: match.id,
        sequence: match.sequence.toString(),
        dead: true,
        message: `Matched envelope ${match.id} has source ${match.account}, not ${account.account_id}`,
        findingSeverity: 'error',
      });
      continue;
    }
    const classified = classifyPreAuthEnvelope(match, accountSequence, now);
    reports.push({
      key: signer.key,
      weight: signer.weight,
      status: classified.status,
      hashHex,
      envelopeId: match.id,
      sequence: match.sequence.toString(),
      maxTime: match.maxTime.toString(),
      dead: classified.dead,
      message: classified.message,
      findingSeverity:
        classified.status === 'valid'
          ? 'info'
          : classified.dead
            ? 'error'
            : classified.status === 'queued' || classified.status === 'not-yet-valid'
              ? 'info'
              : 'warning',
    });
  }

  if (unreadable.length > 0) {
    reports.push({
      key: '(unreadable envelopes)',
      weight: 0,
      status: 'invalid-key',
      dead: false,
      message: `Skipped ${unreadable.length} unreadable envelope(s): ${unreadable.join('; ')}`,
      findingSeverity: 'warning',
    });
  }

  const deadSigners = reports.filter((report) => report.dead && report.status !== 'invalid-key');
  const invalidKeyCount = reports.filter((report) => report.status === 'invalid-key').length;
  const cleanup: PreAuthCleanupStep[] = deadSigners.map((report) => ({
    operation: 'SetOptions',
    description: `Remove the dead PreAuthTx signer ${report.key} (${report.status}) by setting its weight to 0.`,
    signer: { preAuthTx: report.key, weight: 0 },
    removes: report.key,
  }));

  const ok = !reports.some((report) => report.findingSeverity === 'error');
  return {
    account: account.account_id,
    sequence: accountSequence.toString(),
    networkPassphrase: passphrase,
    signers: reports,
    live: reports.length - deadSigners.length - invalidKeyCount,
    dead: deadSigners.length,
    lockedReserveXlm: Number((deadSigners.length * baseReserve).toFixed(7)),
    cleanup,
    ok,
  };
}

function stripTrailingSlashes(value: string): string {
  let end = value.length;
  while (end > 0 && value.charCodeAt(end - 1) === 47) end -= 1;
  return value.slice(0, end);
}

/** Reads the account JSON from Horizon (read-only). */
export async function fetchAccountForPreAuthAudit(
  accountId: string,
  horizonUrl: string,
  fetchImpl: typeof fetch = fetch,
): Promise<PreAuthAccountSnapshot> {
  if (!StrKey.isValidEd25519PublicKey(accountId)) {
    throw new TypeError(`"${accountId}" is not a valid G... account id`);
  }
  const url = `${stripTrailingSlashes(horizonUrl)}/accounts/${accountId}`;
  const response = await fetchImpl(url, {
    headers: { Accept: 'application/json' },
    signal: AbortSignal.timeout(10_000),
  });
  if (!response.ok) {
    throw new Error(`Horizon returned HTTP ${response.status} for ${url}`);
  }
  const body = (await response.json()) as Record<string, unknown>;
  if (typeof body.account_id !== 'string' || body.sequence === undefined) {
    throw new Error('Horizon account record is missing account_id or sequence');
  }
  return {
    account_id: body.account_id,
    sequence: String(body.sequence),
    signers: Array.isArray(body.signers) ? (body.signers as PreAuthSignerInput[]) : undefined,
    thresholds: body.thresholds as PreAuthAccountSnapshot['thresholds'],
  };
}

/** Parses an untrusted JSON account snapshot and validates its shape. */
export function parsePreAuthAccountSnapshot(
  raw: unknown,
  label = 'account snapshot',
): PreAuthAccountSnapshot {
  if (typeof raw !== 'object' || raw === null || Array.isArray(raw)) {
    throw new Error(`${label}: expected a Horizon account object`);
  }
  const record = raw as Record<string, unknown>;
  const id = typeof record.account_id === 'string' ? record.account_id : record.id;
  if (typeof id !== 'string' || !StrKey.isValidEd25519PublicKey(id)) {
    throw new Error(`${label}: account_id must be a valid G... account id`);
  }
  if (record.sequence === undefined || !/^\d+$/.test(String(record.sequence))) {
    throw new Error(`${label}: sequence must be a decimal integer`);
  }
  if (record.signers !== undefined && !Array.isArray(record.signers)) {
    throw new Error(`${label}: signers must be an array`);
  }
  return {
    account_id: id,
    sequence: String(record.sequence),
    signers: (record.signers as PreAuthSignerInput[] | undefined) ?? [],
    ...(record.thresholds !== undefined
      ? { thresholds: record.thresholds as PreAuthAccountSnapshot['thresholds'] }
      : {}),
  };
}

/** Parses a transaction hash from a `T...` signer for diagnostics. */
export function preAuthTxHash(key: string): string | undefined {
  return decodePreAuthKey(key)?.toString('hex');
}

/** Builds a `T...` signer key for a transaction hash on a network. */
export function preAuthTxKeyForTransaction(xdr: string, networkPassphrase: string): string {
  const parsed = TransactionBuilder.fromXDR(xdr, networkPassphrase);
  return StrKey.encodePreAuthTx(parsed.hash());
}

export function renderPreAuthReport(report: PreAuthAuditReport): string {
  const lines: string[] = [];
  lines.push(`PreAuthTx audit: ${report.account} (sequence ${report.sequence})`);
  lines.push(`  network: ${networkName(report.networkPassphrase)}`);
  lines.push(`  live signers: ${report.live}`);
  lines.push(`  dead signers: ${report.dead}`);
  lines.push(`  locked reserve: ${report.lockedReserveXlm} XLM`);
  lines.push('');
  if (report.signers.length === 0) {
    lines.push('No PreAuthTx signers found.');
  } else {
    lines.push('Signers:');
    for (const signer of report.signers) {
      lines.push(`  - [${signer.status}] ${signer.key} (weight ${signer.weight})`);
      lines.push(`      ${signer.message}`);
    }
  }
  lines.push('');
  if (report.cleanup.length > 0) {
    lines.push('Recommended cleanup (SetOptionsOp):');
    for (const step of report.cleanup) lines.push(`  - ${step.description}`);
    lines.push('');
  }
  lines.push(
    report.ok
      ? 'Result: no blocking PreAuthTx problems found.'
      : 'Result: dead or invalid PreAuthTx signers found.',
  );
  return `${lines.join('\n')}\n`;
}

export class PreAuthTxAuditor {
  private readonly defaults: Pick<PreAuthAuditInput, 'networkPassphrase' | 'baseReserveXlm'>;

  constructor(defaults: Pick<PreAuthAuditInput, 'networkPassphrase' | 'baseReserveXlm'> = {}) {
    this.defaults = defaults;
  }

  audit(input: PreAuthAuditInput): PreAuthAuditReport {
    return auditPreAuthTxSigners({ ...this.defaults, ...input });
  }

  render(report: PreAuthAuditReport): string {
    return renderPreAuthReport(report);
  }
}

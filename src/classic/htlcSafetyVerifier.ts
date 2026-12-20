/**
 * Hash-locked signer (`X...`) HTLC preimage and atomic-swap timeout verifier.
 *
 * Anchors implement cross-chain HTLCs on Stellar with a `sha256_hash` (`X...`)
 * signer — the claim path — and a time-locked refund path. Two mistakes lose
 * funds: a preimage shorter than 32 bytes is brute-forceable, and an
 * initiator's refund timeout that is not strictly later than the responder's
 * lets the responder claim the other chain after the initiator can no longer
 * claim back. An unlocked master key or a single signer that meets the medium
 * threshold lets one party drain the escrow without either path.
 *
 * This verifier checks all three, offline and deterministically.
 */
import { createHash } from 'node:crypto';
import { Networks, StrKey, TransactionBuilder } from '@stellar/stellar-base';

/** Minimum preimage length in bytes (256-bit entropy). */
export const MIN_PREIMAGE_BYTES = 32;
/** Minimum safe timeout margin between chains: one hour. */
export const DEFAULT_MIN_SAFETY_MARGIN_SECONDS = 3600;

export interface HtlcAccountSigner {
  key: string;
  weight: number;
  type?: string;
}

export interface HtlcAccountSnapshot {
  account_id: string;
  /** Master key weight; omit to derive it from the signer list. */
  master_weight?: number;
  thresholds?: { low_threshold?: number; med_threshold?: number; high_threshold?: number };
  signers?: HtlcAccountSigner[];
}

export interface HtlcVerificationInput {
  /** Claim transaction envelope (base64 XDR). */
  claimXdr: string;
  /** Initiator-chain refund transaction envelope (base64 XDR). */
  refundXdr: string;
  /**
   * Optional responder-chain refund envelope. When absent, the claim
   * envelope's `maxTime` is used as the responder's refund cutoff.
   */
  responderRefundXdr?: string;
  /** Preimage bytes (utf8 string or Buffer). Optional; checked when supplied. */
  preimage?: string | Buffer;
  /** Hash-lock signer key (`X...`). Derived from the preimage when omitted. */
  hashSignerKey?: string;
  /** Account state of the escrow, to check the lock and thresholds. */
  account?: HtlcAccountSnapshot;
  /** Signer keys allowed to take the refund path (after the timelock). */
  refundSignerKeys?: string[];
  networkPassphrase?: string;
  /** Current ledger time in Unix seconds. */
  now?: number;
  /** Required margin between responder and initiator refund cutoffs. */
  minSafetyMarginSeconds?: number;
}

export interface HtlcFinding {
  id: string;
  severity: 'error' | 'warning' | 'info';
  message: string;
}

export interface HtlcEnvelopeSummary {
  source: string;
  sequence: string;
  minTime: string;
  maxTime: string;
}

export interface HtlcReport {
  claim: HtlcEnvelopeSummary;
  refundInitiator: HtlcEnvelopeSummary;
  refundResponder?: HtlcEnvelopeSummary;
  /** `T_refund_initiator - T_refund_responder`, or `null` when a bound is missing. */
  timeoutMarginSeconds: number | null;
  preimageBytes?: number;
  preimageHashHex?: string | null;
  hashSignerKey: string | null;
  findings: HtlcFinding[];
  /** `false` when any finding is an error. */
  ok: boolean;
}

interface ParsedHtlcEnvelope {
  summary: HtlcEnvelopeSummary;
  maxTime: bigint;
  minTime: bigint;
}

function parseEnvelope(xdr: string, passphrase: string): ParsedHtlcEnvelope {
  const parsed = TransactionBuilder.fromXDR(xdr, passphrase);
  const tx = 'innerTransaction' in parsed ? parsed.innerTransaction : parsed;
  const bounds = tx.timeBounds;
  const minTime = bounds?.minTime ?? '0';
  const maxTime = bounds?.maxTime ?? '0';
  return {
    summary: {
      source: tx.source,
      sequence: String(tx.sequence),
      minTime,
      maxTime,
    },
    minTime: BigInt(minTime),
    maxTime: BigInt(maxTime),
  };
}

/** Decodes an `X...` sha256 hash signer and returns its 32-byte hash. */
export function decodeHashLockSigner(key: string): Buffer {
  if (!key.startsWith('X')) {
    throw new TypeError(`Hash-lock signer must start with "X"; got "${key}"`);
  }
  let decoded: Buffer;
  try {
    decoded = StrKey.decodeSha256Hash(key);
  } catch (error) {
    throw new TypeError(`Invalid X... hash-lock signer "${key}": ${(error as Error).message}`, {
      cause: error,
    });
  }
  if (decoded.length !== 32) {
    throw new TypeError(`Hash-lock signer must encode 32 bytes; got ${decoded.length}`);
  }
  return decoded;
}

/** SHA-256 of the preimage as a 32-byte buffer. */
export function sha256Preimage(preimage: string | Buffer): Buffer {
  return createHash('sha256')
    .update(typeof preimage === 'string' ? Buffer.from(preimage, 'utf8') : preimage)
    .digest();
}

/** Encodes a 32-byte SHA-256 digest as an `X...` signer key. */
export function encodeHashLockSigner(hash: Buffer): string {
  if (hash.length !== 32) throw new RangeError('A sha256 hash has 32 bytes');
  return StrKey.encodeSha256Hash(hash);
}

/** Verifies a preimage against an `X...` signer, enforcing 32 bytes or more. */
export function checkPreimage(
  preimage: string | Buffer,
  signerKey?: string,
): { bytes: number; hashHex: string; matches: boolean | null; findings: HtlcFinding[] } {
  const bytes =
    typeof preimage === 'string' ? Buffer.from(preimage, 'utf8').length : preimage.length;
  const hash = sha256Preimage(preimage);
  const hashHex = hash.toString('hex');
  const findings: HtlcFinding[] = [];
  if (bytes < MIN_PREIMAGE_BYTES) {
    findings.push({
      id: 'short-preimage',
      severity: 'error',
      message: `Preimage is ${bytes} byte(s); a hash lock needs at least ${MIN_PREIMAGE_BYTES} bytes (256 bits) of entropy`,
    });
  }
  let matches: boolean | null = null;
  if (signerKey !== undefined) {
    let expected: Buffer | undefined;
    try {
      expected = decodeHashLockSigner(signerKey);
    } catch (error) {
      findings.push({
        id: 'invalid-hash-signer',
        severity: 'error',
        message: (error as Error).message,
      });
    }
    if (expected !== undefined) {
      matches = expected.equals(hash);
      if (!matches) {
        findings.push({
          id: 'preimage-mismatch',
          severity: 'error',
          message: `sha256(preimage) ${hashHex} does not match signer ${signerKey}`,
        });
      }
    }
  }
  return { bytes, hashHex, matches, findings };
}

function checkTimeoutOrdering(
  refundInitiator: ParsedHtlcEnvelope,
  refundResponder: ParsedHtlcEnvelope,
  margin: bigint,
  findings: HtlcFinding[],
): number | null {
  if (refundInitiator.maxTime === 0n || refundResponder.maxTime === 0n) {
    findings.push({
      id: 'missing-timeout',
      severity: 'error',
      message:
        'Claim and refund envelopes must set timeBounds.maxTime so the timeout ordering can be checked',
    });
    return null;
  }
  const delta = refundInitiator.maxTime - refundResponder.maxTime;
  if (delta <= 0n) {
    findings.push({
      id: 'overlapping-timelocks',
      severity: 'error',
      message: `Initiator refund cutoff ${refundInitiator.maxTime} is not after the responder cutoff ${refundResponder.maxTime}; both chains can be claimed or refunded at once`,
    });
  } else if (delta < margin) {
    findings.push({
      id: 'unsafe-timeout-margin',
      severity: 'error',
      message: `Timeout margin is ${delta} second(s), below the required ${margin} seconds (1 hour minimum on cross-chain swaps)`,
    });
  } else {
    findings.push({
      id: 'timeout-margin',
      severity: 'info',
      message: `Initiator refund cutoff is ${delta} seconds after the responder cutoff (minimum ${margin})`,
    });
  }
  return Number(delta);
}

function masterWeightOf(account: HtlcAccountSnapshot): number {
  if (account.master_weight !== undefined) return account.master_weight;
  const master = (account.signers ?? []).find((signer) => signer.key === account.account_id);
  return master?.weight ?? 0;
}

function checkAccountLock(
  account: HtlcAccountSnapshot,
  hashSignerKey: string | null,
  refundSignerKeys: string[],
  findings: HtlcFinding[],
): void {
  const thresholds = account.thresholds ?? {};
  const med = thresholds.med_threshold ?? 0;
  const masterWeight = masterWeightOf(account);
  if (masterWeight !== 0) {
    findings.push({
      id: 'master-weight-unlocked',
      severity: 'error',
      message: `Escrow master key ${account.account_id} has weight ${masterWeight}; it must be locked to 0 so the owner cannot extract funds without the preimage or refund timelock`,
    });
  }
  if (med <= 0) {
    findings.push({
      id: 'zero-threshold',
      severity: 'warning',
      message: 'Account medium threshold is 0, so any signer (or none) can authorise payments',
    });
  }
  const signers = (account.signers ?? []).filter((signer) => signer.key !== account.account_id);
  const hashSigner = hashSignerKey
    ? signers.find((signer) => signer.key === hashSignerKey || signer.type === 'sha256_hash')
    : signers.find((signer) => signer.key.startsWith('X') || signer.type === 'sha256_hash');
  const resolvedHashKey = hashSignerKey ?? hashSigner?.key ?? null;
  if (resolvedHashKey === null) {
    findings.push({
      id: 'missing-hash-signer',
      severity: 'error',
      message: 'Escrow account has no X... sha256 hash signer for the claim path',
    });
  } else if (hashSigner === undefined) {
    findings.push({
      id: 'missing-hash-signer',
      severity: 'error',
      message: `Escrow account signers do not include the hash-lock signer ${resolvedHashKey}`,
    });
  } else if (med > 0 && hashSigner.weight < med) {
    findings.push({
      id: 'claim-threshold-unreachable',
      severity: 'error',
      message: `Hash-lock signer ${resolvedHashKey} has weight ${hashSigner.weight}, below the medium threshold ${med}; a valid preimage cannot claim`,
    });
  }

  const refundKeys =
    refundSignerKeys.length > 0
      ? refundSignerKeys
      : signers.filter((signer) => !signer.key.startsWith('X')).map((signer) => signer.key);
  if (refundKeys.length === 0) {
    findings.push({
      id: 'missing-refund-signer',
      severity: 'error',
      message: 'Escrow account has no refund signer for the timelocked refund path',
    });
  } else {
    const refundWeight = signers
      .filter((signer) => refundKeys.includes(signer.key))
      .reduce((sum, signer) => sum + Math.max(signer.weight, 0), 0);
    if (med > 0 && refundWeight < med) {
      findings.push({
        id: 'refund-threshold-unreachable',
        severity: 'error',
        message: `Refund signer weight ${refundWeight} is below the medium threshold ${med}; the timelocked refund cannot be submitted`,
      });
    }
  }

  // Any other single signer that alone meets the medium threshold can extract
  // funds without the preimage or the refund timelock.
  for (const signer of signers) {
    if (signer.key.startsWith('X')) continue;
    if (refundKeys.includes(signer.key)) continue;
    if (med > 0 && signer.weight >= med) {
      findings.push({
        id: 'unilateral-signer',
        severity: 'error',
        message: `Signer ${signer.key} has weight ${signer.weight} and alone meets the medium threshold ${med}, allowing unilateral extraction`,
      });
    }
  }
}

/** Verifies an HTLC claim/refund pair, preimage, timeout ordering and account lock. */
export function verifyHtlc(input: HtlcVerificationInput): HtlcReport {
  const passphrase = input.networkPassphrase ?? Networks.PUBLIC;
  const margin = BigInt(input.minSafetyMarginSeconds ?? DEFAULT_MIN_SAFETY_MARGIN_SECONDS);
  const findings: HtlcFinding[] = [];

  let claim: ParsedHtlcEnvelope;
  let refundInitiator: ParsedHtlcEnvelope;
  let refundResponder: ParsedHtlcEnvelope | undefined;
  try {
    claim = parseEnvelope(input.claimXdr, passphrase);
    refundInitiator = parseEnvelope(input.refundXdr, passphrase);
    if (input.responderRefundXdr !== undefined) {
      refundResponder = parseEnvelope(input.responderRefundXdr, passphrase);
    }
  } catch (error) {
    throw new TypeError(`Cannot decode HTLC transaction XDR: ${(error as Error).message}`, {
      cause: error,
    });
  }
  const responderDeadline = refundResponder ?? claim;

  const now = input.now ?? Math.floor(Date.now() / 1000);
  if (responderDeadline.maxTime !== 0n && responderDeadline.maxTime < BigInt(now)) {
    findings.push({
      id: 'expired-timelock',
      severity: 'warning',
      message: `Responder cutoff ${responderDeadline.maxTime} is already in the past (ledger time ${now}); the swap window is closed`,
    });
  }

  const timeoutMarginSeconds = checkTimeoutOrdering(
    refundInitiator,
    responderDeadline,
    margin,
    findings,
  );

  let hashSignerKey = input.hashSignerKey ?? null;
  if (hashSignerKey !== null) {
    try {
      decodeHashLockSigner(hashSignerKey);
    } catch (error) {
      findings.push({
        id: 'invalid-hash-signer',
        severity: 'error',
        message: (error as Error).message,
      });
    }
  }
  let preimageBytes: number | undefined;
  let preimageHashHex: string | null | undefined;
  if (input.preimage !== undefined) {
    const result = checkPreimage(input.preimage, hashSignerKey ?? undefined);
    preimageBytes = result.bytes;
    preimageHashHex = result.hashHex;
    findings.push(...result.findings);
    if (hashSignerKey === null)
      hashSignerKey = encodeHashLockSigner(Buffer.from(result.hashHex, 'hex'));
  }

  if (input.account !== undefined) {
    checkAccountLock(input.account, hashSignerKey, input.refundSignerKeys ?? [], findings);
  }

  const ok = !findings.some((finding) => finding.severity === 'error');
  return {
    claim: claim.summary,
    refundInitiator: refundInitiator.summary,
    ...(refundResponder !== undefined ? { refundResponder: refundResponder.summary } : {}),
    timeoutMarginSeconds,
    ...(preimageBytes !== undefined ? { preimageBytes } : {}),
    ...(preimageHashHex !== undefined ? { preimageHashHex } : {}),
    hashSignerKey,
    findings,
    ok,
  };
}

export function renderHtlcReport(report: HtlcReport): string {
  const lines: string[] = [];
  lines.push('HTLC safety verification:');
  lines.push(`  claim:          source ${report.claim.source}, maxTime ${report.claim.maxTime}`);
  lines.push(
    `  refund initiator: source ${report.refundInitiator.source}, maxTime ${report.refundInitiator.maxTime}`,
  );
  if (report.refundResponder !== undefined) {
    lines.push(
      `  refund responder: source ${report.refundResponder.source}, maxTime ${report.refundResponder.maxTime}`,
    );
  }
  lines.push(
    `  timeout margin: ${report.timeoutMarginSeconds === null ? 'unknown' : `${report.timeoutMarginSeconds}s`}`,
  );
  if (report.preimageBytes !== undefined) {
    lines.push(`  preimage: ${report.preimageBytes} byte(s), sha256 ${report.preimageHashHex}`);
  }
  if (report.hashSignerKey !== null) lines.push(`  hash signer: ${report.hashSignerKey}`);
  lines.push('');
  lines.push('Findings:');
  for (const finding of report.findings) {
    lines.push(`  - [${finding.severity}] ${finding.message}`);
  }
  lines.push('');
  lines.push(report.ok ? 'Result: HTLC is safe.' : 'Result: UNSAFE HTLC configuration.');
  return `${lines.join('\n')}\n`;
}

export class HtlcSafetyVerifier {
  constructor(
    private readonly defaults: Pick<
      HtlcVerificationInput,
      'networkPassphrase' | 'minSafetyMarginSeconds'
    > = {},
  ) {}

  verify(input: HtlcVerificationInput): HtlcReport {
    return verifyHtlc({ ...this.defaults, ...input });
  }

  render(report: HtlcReport): string {
    return renderHtlcReport(report);
  }
}

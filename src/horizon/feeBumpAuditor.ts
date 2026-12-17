/**
 * CAP-15 FeeBumpTransactionEnvelope structural, signature and fee-cap auditor.
 *
 * A fee-bump envelope wraps a signed inner transaction in an outer transaction
 * paid for by a sponsor. The auditor checks the fee ratio, the outer and inner
 * Ed25519 signatures, the configured XLM safety cap, and optional parity with
 * the sponsor accounts declared in a parsed `stellar.toml`.
 */
import {
  Keypair,
  Networks,
  StrKey,
  TransactionBuilder,
  encodeMuxedAccountToAddress,
  extractBaseAddress,
  xdr,
} from '@stellar/stellar-base';
import type { FeeBumpTransaction } from '@stellar/stellar-base';

const STROOPS_PER_XLM = 10_000_000n;
const DEFAULT_MAX_FEE_XLM = '100';

export type FeeBumpFindingSeverity = 'error' | 'warning';

export interface FeeBumpFinding {
  code: string;
  severity: FeeBumpFindingSeverity;
  message: string;
  suggestion?: string;
}

export interface SignatureSummary {
  total: number;
  valid: number;
  invalid: number;
  unverified: number;
}

export interface FeeBumpDecodedEnvelope {
  outerFeeStroops: string;
  innerFeeStroops: string;
  outerFeeXlm: string;
  innerFeeXlm: string;
  opCount: number;
  feeSource: string;
  innerSource: string;
  outerHash: string;
  innerHash: string;
  outerSignatures: SignatureSummary;
  innerSignatures: SignatureSummary;
}

export interface FeeBumpAuditResult {
  ok: boolean;
  findings: FeeBumpFinding[];
  decoded?: FeeBumpDecodedEnvelope;
}

export interface FeeBumpAuditOptions {
  /** Network the envelope is signed for. Defaults to Stellar public network. */
  networkPassphrase?: string;
  /** Maximum outer fee in XLM. Defaults to 100 XLM. */
  maxFeeXlm?: string | number;
  /** Parsed stellar.toml used to cross-check the fee source sponsor account. */
  toml?: Record<string, unknown>;
  /** Explicit list of sponsor accounts; overrides accounts found in `toml`. */
  sponsorAccounts?: string[];
  /** Extra Ed25519 public keys that may legitimately sign either layer. */
  signerKeys?: string[];
}

function parseDecimalToScaled(value: string | number, decimals: number): bigint {
  const text = typeof value === 'number' ? value.toString() : value.trim();
  if (!/^\d+(\.\d+)?$/.test(text) && !/^\.\d+$/.test(text)) {
    throw new Error(`Invalid decimal value "${text}".`);
  }
  const [whole = '0', fraction = ''] = text.split('.');
  if (fraction.length > decimals) {
    throw new Error(`Value "${text}" has more than ${decimals} decimal places.`);
  }
  const padded = fraction.padEnd(decimals, '0');
  return BigInt(whole || '0') * 10n ** BigInt(decimals) + BigInt(padded || '0');
}

function formatScaled(value: bigint, decimals: number): string {
  const negative = value < 0n;
  const abs = negative ? -value : value;
  const scale = 10n ** BigInt(decimals);
  const whole = abs / scale;
  const fraction = (abs % scale).toString().padStart(decimals, '0').replace(/0+$/, '');
  return `${negative ? '-' : ''}${whole}${fraction ? `.${fraction}` : ''}`;
}

function stroopsToXlm(stroops: bigint): string {
  return formatScaled(stroops, 7);
}

function accountIdOf(muxed: xdr.MuxedAccount): string {
  return encodeMuxedAccountToAddress(muxed, true);
}

function baseAccountOf(address: string): string | undefined {
  try {
    const base = extractBaseAddress(address);
    return StrKey.isValidEd25519PublicKey(base) ? base : undefined;
  } catch {
    return undefined;
  }
}

function readSignature(sig: xdr.DecoratedSignature): {
  hint: string;
  bytes: Buffer;
} {
  return {
    hint: sig.hint().toString('hex'),
    bytes: Buffer.from(sig.signature()),
  };
}

function verifySignatureLayer(
  signatures: xdr.DecoratedSignature[],
  hash: Buffer,
  candidateAddresses: string[],
): SignatureSummary {
  const candidates: { keypair: Keypair; hint: string }[] = [];
  for (const address of candidateAddresses) {
    const base = baseAccountOf(address);
    if (!base) continue;
    const keypair = Keypair.fromPublicKey(base);
    candidates.push({ keypair, hint: keypair.signatureHint().toString('hex') });
  }

  let valid = 0;
  let invalid = 0;
  let unverified = 0;
  for (const raw of signatures) {
    const { hint, bytes } = readSignature(raw);
    const matching = candidates.filter((candidate) => candidate.hint === hint);
    if (matching.length === 0) {
      unverified++;
      continue;
    }
    const verified = matching.some(({ keypair }) => keypair.verify(hash, bytes));
    if (verified) valid++;
    else invalid++;
  }
  return { total: signatures.length, valid, invalid, unverified };
}

function hasCandidateSignature(signatures: xdr.DecoratedSignature[], address: string): boolean {
  const base = baseAccountOf(address);
  if (!base) return false;
  const hint = Keypair.fromPublicKey(base).signatureHint().toString('hex');
  return signatures.some((sig) => readSignature(sig).hint === hint);
}

function collectTomlAccounts(toml: Record<string, unknown> | undefined): string[] {
  if (!toml) return [];
  const accounts = new Set<string>();
  const add = (value: unknown): void => {
    if (typeof value === 'string') accounts.add(value);
  };
  add(toml.SIGNING_KEY);
  add(toml.URI_REQUEST_SIGNING_KEY);
  for (const field of ['ACCOUNTS', 'SPONSOR_ACCOUNTS', 'FEE_BUMP_SPONSORS']) {
    const list = toml[field];
    if (Array.isArray(list)) list.forEach(add);
  }
  return [...accounts];
}

export class FeeBumpEnvelopeAuditor {
  private readonly defaultOptions: FeeBumpAuditOptions;

  constructor(options: FeeBumpAuditOptions = {}) {
    this.defaultOptions = options;
  }

  /**
   * Decodes and audits one base64 `ENVELOPE_TYPE_TX_FEE_BUMP` envelope.
   * Throws when the XDR is malformed or is not a fee-bump envelope.
   */
  audit(envelopeXdr: string, options: FeeBumpAuditOptions = {}): FeeBumpAuditResult {
    const opts = { ...this.defaultOptions, ...options };
    const networkPassphrase = opts.networkPassphrase ?? Networks.PUBLIC;
    let envelope: xdr.TransactionEnvelope;
    try {
      envelope = xdr.TransactionEnvelope.fromXDR(envelopeXdr, 'base64');
    } catch (error) {
      throw new Error(
        `Invalid transaction envelope XDR: ${error instanceof Error ? error.message : String(error)}`,
        { cause: error },
      );
    }
    if (envelope.switch() !== xdr.EnvelopeType.envelopeTypeTxFeeBump()) {
      throw new Error(`Expected ENVELOPE_TYPE_TX_FEE_BUMP, received ${envelope.switch().name}.`);
    }

    const feeBumpEnvelope = envelope.value() as xdr.FeeBumpTransactionEnvelope;
    const outerTx = feeBumpEnvelope.tx() as xdr.FeeBumpTransaction;
    const outerSignatures = feeBumpEnvelope.signatures();
    const innerEnvelope = outerTx.innerTx().v1();
    const innerTx = innerEnvelope.tx();
    const innerSignatures = innerEnvelope.signatures();

    // Build the SDK wrappers: they compute the exact CAP-15 signature hashes.
    const feeBumpTransaction: FeeBumpTransaction = TransactionBuilder.fromXDR(
      envelopeXdr,
      networkPassphrase,
    ) as FeeBumpTransaction;
    const outerHash = feeBumpTransaction.hash();
    const innerHash = feeBumpTransaction.innerTransaction.hash();

    const outerFee = BigInt(outerTx.fee().toString());
    const innerFee = BigInt(innerTx.fee().toString());
    const opCount = innerTx.operations().length;
    const feeSource = accountIdOf(outerTx.feeSource());
    const innerSource = accountIdOf(innerTx.sourceAccount());
    const candidates = [feeSource, innerSource, ...(opts.signerKeys ?? [])];

    const outerSummary = verifySignatureLayer(outerSignatures, outerHash, candidates);
    const innerSummary = verifySignatureLayer(innerSignatures, innerHash, candidates);
    const decoded: FeeBumpDecodedEnvelope = {
      outerFeeStroops: outerFee.toString(),
      innerFeeStroops: innerFee.toString(),
      outerFeeXlm: stroopsToXlm(outerFee),
      innerFeeXlm: stroopsToXlm(innerFee),
      opCount,
      feeSource,
      innerSource,
      outerHash: outerHash.toString('hex'),
      innerHash: innerHash.toString('hex'),
      outerSignatures: outerSummary,
      innerSignatures: innerSummary,
    };

    const findings: FeeBumpFinding[] = [];

    if (opCount === 0) {
      findings.push({
        code: 'feebump/invalid-operation-count',
        severity: 'error',
        message:
          'Fee-bump inner transaction has no operations, so fee-per-operation cannot be checked.',
        suggestion: 'Wrap a signed inner transaction that contains at least one operation.',
      });
    } else if (outerFee * BigInt(opCount) < innerFee * BigInt(opCount + 1)) {
      findings.push({
        code: 'feebump/insufficient-fee',
        severity: 'error',
        message: `Outer fee ${decoded.outerFeeStroops} stroops is insufficient: effective outer fee per operation (${opCount + 1} operations) must not be lower than inner fee per operation (${opCount} operations).`,
        suggestion: `Raise the outer fee to at least ${formatScaled(
          (innerFee * BigInt(opCount + 1) + BigInt(opCount) - 1n) / BigInt(opCount),
          0,
        )} stroops.`,
      });
    }

    const maxFeeXlm = opts.maxFeeXlm ?? DEFAULT_MAX_FEE_XLM;
    let maxFeeStroops: bigint;
    try {
      maxFeeStroops = parseDecimalToScaled(maxFeeXlm, 7);
    } catch (error) {
      throw new Error(
        `Invalid maxFeeXlm value: ${error instanceof Error ? error.message : String(error)}`,
        { cause: error },
      );
    }
    if (outerFee > maxFeeStroops) {
      const likelyStroopMistake = outerFee >= STROOPS_PER_XLM * maxFeeStroops && maxFeeStroops > 0n;
      findings.push({
        code: 'feebump/fee-exceeds-max',
        severity: 'error',
        message: `Outer fee ${decoded.outerFeeXlm} XLM exceeds the maximum safety cap of ${String(maxFeeXlm)} XLM${likelyStroopMistake ? ' (likely a stroop-vs-XLM 10^7 unit mistake)' : ''}.`,
        suggestion:
          'Set the outer fee in stroops correctly, or raise --max-fee-xlm if this is intentional.',
      });
    }

    if (outerSignatures.length === 0) {
      findings.push({
        code: 'feebump/missing-outer-signature',
        severity: 'error',
        message: 'Fee-bump envelope has no outer signature.',
        suggestion: 'Sign the fee-bump transaction hash with the fee-source account key.',
      });
    } else {
      if (!hasCandidateSignature(outerSignatures, feeSource)) {
        findings.push({
          code: 'feebump/missing-fee-source-signature',
          severity: 'error',
          message: `No outer signature matches the fee source account ${feeSource}.`,
          suggestion: 'Add a signature from the fee source account over the outer fee-bump hash.',
        });
      }
      if (outerSummary.invalid > 0) {
        findings.push({
          code: 'feebump/invalid-outer-signature',
          severity: 'error',
          message: `${outerSummary.invalid} outer fee-bump signature(s) failed Ed25519 verification over the outer transaction hash.`,
          suggestion: 'Re-sign the fee-bump transaction after all outer fields are final.',
        });
      }
      if (outerSummary.unverified > 0) {
        findings.push({
          code: 'feebump/unverified-outer-signature',
          severity: 'warning',
          message: `${outerSummary.unverified} outer signature(s) use signer hints that are not the fee source, inner source, or supplied signer keys.`,
          suggestion:
            'Pass the other signer public keys in signerKeys to verify multi-signature fee bumps.',
        });
      }
    }

    if (innerSignatures.length === 0) {
      findings.push({
        code: 'feebump/missing-inner-signature',
        severity: 'error',
        message: 'Wrapped inner transaction has no signature.',
        suggestion: 'Attach the user’s original inner transaction signature before fee-bumping.',
      });
    } else {
      if (!hasCandidateSignature(innerSignatures, innerSource)) {
        findings.push({
          code: 'feebump/missing-inner-source-signature',
          severity: 'error',
          message: `No inner signature matches the inner source account ${innerSource}.`,
          suggestion: 'Keep the inner transaction’s original source-account signature intact.',
        });
      }
      if (innerSummary.invalid > 0) {
        findings.push({
          code: 'feebump/invalid-inner-signature',
          severity: 'error',
          message: `${innerSummary.invalid} inner signature(s) failed Ed25519 verification over the inner transaction hash.`,
          suggestion: 'Do not modify the inner transaction after it was signed.',
        });
      }
      if (innerSummary.unverified > 0) {
        findings.push({
          code: 'feebump/unverified-inner-signature',
          severity: 'warning',
          message: `${innerSummary.unverified} inner signature(s) use signer hints that are not the inner source, fee source, or supplied signer keys.`,
          suggestion:
            'Pass the other signer public keys in signerKeys to verify multi-signature inner transactions.',
        });
      }
    }

    const sponsorAccounts = opts.sponsorAccounts ?? collectTomlAccounts(opts.toml);
    if (sponsorAccounts.length > 0) {
      const baseSource = baseAccountOf(feeSource) ?? feeSource;
      const normalized = new Set(
        sponsorAccounts.map((account) => baseAccountOf(account) ?? account),
      );
      if (!normalized.has(baseSource)) {
        findings.push({
          code: 'feebump/fee-source-not-declared',
          severity: 'error',
          message: `Fee source ${feeSource} is not a declared sponsor account in stellar.toml.`,
          suggestion:
            'Add the sponsor account to ACCOUNTS or SIGNING_KEY, or use a declared sponsor as feeSource.',
        });
      }
    }

    return {
      ok: !findings.some((finding) => finding.severity === 'error'),
      findings,
      decoded,
    };
  }

  /** Convenience wrapper that rejects envelopes with any error finding. */
  verify(envelopeXdr: string, options: FeeBumpAuditOptions = {}): boolean {
    return this.audit(envelopeXdr, options).ok;
  }
}

export function auditFeeBumpEnvelope(
  envelopeXdr: string,
  options: FeeBumpAuditOptions = {},
): FeeBumpAuditResult {
  return new FeeBumpEnvelopeAuditor().audit(envelopeXdr, options);
}

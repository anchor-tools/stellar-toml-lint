/**
 * Multiplexed (muxed) account (`M...`) derivation, checksum, and memo-conflict
 * validator (CAP-27 / SEP-23).
 *
 * An `M...` address embeds a 32-byte Ed25519 public key plus a 64-bit unsigned
 * muxed id, with a CRC-16/XModem checksum handled by the strkey encoding.
 */
import { StrKey } from '@stellar/stellar-base';
import { xdr } from '@stellar/stellar-base';

export interface MuxedAccountInfo {
  address: string;
  baseAddress: string;
  baseGAddress: string;
  underlyingAddress: string;
  ed25519PublicKey: string;
  muxedId: bigint;
  id: bigint;
  uint64: bigint;
  valid: boolean;
  error?: string;
}

export interface MuxedMemoConflictResult {
  hasConflict: boolean;
  conflict: boolean;
  muxedDestination: boolean;
  memoPresent: boolean;
  memo?: string;
  memoType?: string;
  message?: string;
}

export interface MuxedValidationResult {
  valid: boolean;
  address?: string;
  baseAddress?: string;
  muxedId?: bigint;
  conflicts?: MuxedMemoConflictResult;
  errors: string[];
  error?: string;
}

export function normalizeMuxedId(value: bigint | number | string): bigint {
  if (typeof value === 'bigint') return value;
  if (typeof value === 'number') {
    if (!Number.isSafeInteger(value) || value < 0) {
      // fall through to BigInt parsing for safety
    }
    return BigInt(value);
  }
  return BigInt(value);
}

export function decodeMuxedAccount(address: string): MuxedAccountInfo {
  if (typeof address !== 'string' || !address.startsWith('M')) {
    throw new Error(`Not a muxed M-address: ${address}`);
  }
  if (!StrKey.isValidMed25519PublicKey(address)) {
    throw new Error(`Invalid muxed account checksum or encoding: ${address}`);
  }
  const decoded = StrKey.decodeMed25519PublicKey(address);
  if (decoded.length !== 40) {
    throw new Error(`Invalid muxed account length: ${decoded.length}`);
  }
  const ed25519 = decoded.subarray(0, 32);
  const idBytes = decoded.subarray(32, 40);
  const baseAddress = StrKey.encodeEd25519PublicKey(Buffer.from(ed25519));
  const muxedId = idBytes.readBigUInt64BE(0);
  return {
    address,
    baseAddress,
    baseGAddress: baseAddress,
    underlyingAddress: baseAddress,
    ed25519PublicKey: baseAddress,
    muxedId,
    id: muxedId,
    uint64: muxedId,
    valid: true,
  };
}

export function tryDecodeMuxedAccount(address: string): MuxedAccountInfo | null {
  try {
    return decodeMuxedAccount(address);
  } catch {
    return null;
  }
}

export function encodeMuxedAccount(baseAddress: string, id: bigint | number | string): string {
  const ed25519 = StrKey.decodeEd25519PublicKey(baseAddress);
  if (ed25519.length !== 32) throw new Error('Invalid Ed25519 public key');
  const buf = Buffer.alloc(40);
  Buffer.from(ed25519).copy(buf, 0);
  buf.writeBigUInt64BE(BigInt(id), 32);
  return StrKey.encodeMed25519PublicKey(buf);
}

export function isValidMuxedAccount(address: string): boolean {
  try {
    decodeMuxedAccount(address);
    return true;
  } catch {
    return false;
  }
}

export function muxedIdToBigInt(id: bigint | number | string): bigint {
  return BigInt(id);
}

export function validateMuxedAddress(address: string): MuxedValidationResult {
  const errors: string[] = [];
  let info: MuxedAccountInfo | null = null;
  try {
    info = decodeMuxedAccount(address);
  } catch (e) {
    errors.push((e as Error).message);
  }
  return {
    valid: errors.length === 0 && info !== null,
    address,
    baseAddress: info?.baseAddress,
    muxedId: info?.muxedId,
    errors,
    error: errors[0],
  };
}

function envelopeFromXdr(envelopeXdr: string): xdr.TransactionEnvelope {
  try {
    return xdr.TransactionEnvelope.fromXDR(envelopeXdr, 'base64');
  } catch (e) {
    throw new Error(`Cannot decode transaction envelope XDR: ${(e as Error).message}`);
  }
}

function transactionFromEnvelope(env: xdr.TransactionEnvelope): any {
  if (env.switch().name === 'envelopeTypeTxV0') return env.v0().tx();
  if (env.switch().name === 'envelopeTypeTx') return env.v1().tx();
  return env.feeBump().tx().innerTx().v1().tx();
}

function memoToString(memo: any): string {
  if (!memo) return '';
  const name = memo.switch?.().name ?? '';
  if (name === 'memoNone') return '';
  try {
    if (name === 'memoText') return memo.text?.().toString?.() ?? '';
    if (name === 'memoId') return String(memo.id?.());
    if (name === 'memoHash') return Buffer.from(memo.hash?.()).toString('hex');
    if (name === 'memoReturn') return Buffer.from(memo.retHash?.()).toString('hex');
  } catch {
    // ignore
  }
  return '';
}

function hasMuxedDestinationInEnvelope(env: xdr.TransactionEnvelope): boolean {
  const tx = transactionFromEnvelope(env);
  const ops = tx.operations?.() ?? [];
  // transaction source
  const sources: string[] = [];
  try {
    const src = tx.sourceAccount?.();
    if (src) {
      if (src.switch?.().name === 'keyTypeMuxedEd25519') {
        sources.push('muxed');
      }
    }
  } catch {
    // ignore
  }
  for (const op of ops) {
    try {
      const dest = op.body?.()?.value?.()?.destination?.() ?? op.body?.()?.destination?.();
      // generic: scan stringified xdr for M addresses? fallback below
    } catch {
      // ignore
    }
  }
  // Fallback robust scan: stringify envelope XDR? Instead inspect operation bodies by type.
  let muxed = sources.length > 0;
  for (const op of ops) {
    try {
      const body = op.body();
      const sw = body.switch().name;
      // Many operations have a destination field accessible via body.<op>().destination()
      const opObj = body.value ? body.value() : null;
      const dest = opObj?.destination?.() ?? body?.destination?.();
      if (dest && dest.switch && dest.switch().name === 'keyTypeMuxedEd25519') muxed = true;
    } catch {
      // ignore
    }
  }
  // Also detect M addresses in source account of operations
  for (const op of ops) {
    try {
      const sa = op.sourceAccount?.();
      if (sa && sa.switch && sa.switch().name === 'keyTypeMuxedEd25519') muxed = true;
    } catch {
      // ignore
    }
  }
  return muxed;
}

export function detectMuxedMemoConflict(envelopeXdr: string): MuxedMemoConflictResult {
  let env: xdr.TransactionEnvelope;
  try {
    env = envelopeFromXdr(envelopeXdr);
  } catch (e) {
    return { hasConflict: false, conflict: false, muxedDestination: false, memoPresent: false, message: (e as Error).message };
  }
  const tx = transactionFromEnvelope(env);
  const memo = tx.memo?.();
  const memoStr = memoToString(memo);
  const memoPresent = memoStr !== '' || (memo && memo.switch?.().name !== 'memoNone');
  const muxedDestination = hasMuxedDestinationInEnvelope(env);
  const hasConflict = muxedDestination && !!memoPresent;
  return {
    hasConflict,
    conflict: hasConflict,
    muxedDestination,
    memoPresent: !!memoPresent,
    memo: memoStr,
    memoType: memo?.switch?.().name,
    message: hasConflict ? 'Transaction specifies both a muxed destination (M...) and a non-empty memo' : undefined,
  };
}

export function checkMuxedMemoConflict(envelopeXdr: string): MuxedMemoConflictResult {
  return detectMuxedMemoConflict(envelopeXdr);
}

export function hasMuxedMemoConflict(envelopeXdr: string): boolean {
  return detectMuxedMemoConflict(envelopeXdr).hasConflict;
}

export function validateMuxedEnvelope(envelopeXdr: string, accounts?: string[]): MuxedValidationResult {
  const errors: string[] = [];
  const conflict = detectMuxedMemoConflict(envelopeXdr);
  if (conflict.hasConflict) errors.push(conflict.message ?? 'muxed memo conflict');
  return { valid: errors.length === 0, conflicts: conflict, errors };
}

export class MuxedAccountValidator {
  decode(address: string): MuxedAccountInfo {
    return decodeMuxedAccount(address);
  }
  encode(baseAddress: string, id: bigint | number | string): string {
    return encodeMuxedAccount(baseAddress, id);
  }
  validate(address: string): MuxedValidationResult {
    return validateMuxedAddress(address);
  }
  verify(address: string): MuxedValidationResult {
    return validateMuxedAddress(address);
  }
  audit(input: { address?: string; envelopeXdr?: string; accounts?: string[] } = {}): MuxedValidationResult {
    const errors: string[] = [];
    let addressInfo: MuxedAccountInfo | null = null;
    if (input.address) {
      try {
        addressInfo = decodeMuxedAccount(input.address);
      } catch (e) {
        errors.push((e as Error).message);
      }
    }
    let conflict: MuxedMemoConflictResult | undefined;
    if (input.envelopeXdr) {
      conflict = detectMuxedMemoConflict(input.envelopeXdr);
      if (conflict.hasConflict) errors.push(conflict.message ?? 'muxed memo conflict');
    }
    return {
      valid: errors.length === 0,
      address: input.address,
      baseAddress: addressInfo?.baseAddress,
      muxedId: addressInfo?.muxedId,
      conflicts: conflict,
      errors,
      error: errors[0],
    };
  }
  checkMemoConflict(envelopeXdr: string): MuxedMemoConflictResult {
    return detectMuxedMemoConflict(envelopeXdr);
  }
  detectMemoConflict(envelopeXdr: string): MuxedMemoConflictResult {
    return detectMuxedMemoConflict(envelopeXdr);
  }
  hasMemoConflict(envelopeXdr: string): boolean {
    return hasMuxedMemoConflict(envelopeXdr);
  }
  roundTrip(address: string): boolean {
    try {
      const info = decodeMuxedAccount(address);
      const re = encodeMuxedAccount(info.baseAddress, info.muxedId);
      return re === address;
    } catch {
      return false;
    }
  }
  render(result: MuxedValidationResult): string {
    return JSON.stringify(result, (_k, v) => (typeof v === 'bigint' ? v.toString() : v), 2);
  }
}

// aliases
export const MuxedAccount = MuxedAccountValidator;
export function verifyMuxedAccount(...args: any[]): any {
  const v = new MuxedAccountValidator();
  if (typeof args[0] === 'string' && args[0].startsWith('M')) return v.validate(args[0]);
  if (typeof args[0] === 'string') return v.audit({ address: args[0], envelopeXdr: args[1] });
  return v.audit(args[0] ?? {});
}
export function auditMuxedAccount(input: any): MuxedValidationResult {
  return new MuxedAccountValidator().audit(input ?? {});
}
export function checkMuxedAccount(address: string): MuxedValidationResult {
  return new MuxedAccountValidator().validate(address);
}

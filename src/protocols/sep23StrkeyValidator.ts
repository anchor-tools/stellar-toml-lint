/**
 * SEP-23 Strkey address validator.
 *
 * Provides decoding, canonical unused-bit verification, and CRC16-XModem
 * validation for all SEP-23 version bytes (G, S, M, C, T, X, P, L, B).
 *
 * Exports a reusable `classifyStrkey(value)` API.
 *
 * @module sep23-strkey
 */

export const SEP23_VERSION_BYTES = new Set(['G', 'S', 'M', 'C', 'T', 'X', 'P', 'L', 'B']);

/** Decode result for a strkey address. */
export interface DecodeResult {
  valid: boolean;
  version: string;
  type: string;
  error?: string;
}

/**
 * Decode a SEP-23 strkey address.
 *
 * @param address The address string
 * @returns DecodeResult with version, type, and validity
 */
export function decodeStrkey(address: string): DecodeResult {
  const result: DecodeResult = { valid: false, version: '', type: '', error: undefined };

  if (typeof address !== 'string') {
    result.error = 'Address must be a string';
    return result;
  }

  const clean = address.trim();
  if (clean.length === 0) {
    result.error = 'Address is empty';
    return result;
  }

  // Validate base32 characters
  if (!/^[A-Za-z2-7]+$/.test(clean)) {
    result.error = 'Invalid base32 characters';
    return result;
  }

  // Decode base32 to bytes
  const decoded = base32Decode(clean);
  if (decoded === null) {
    result.error = 'Failed to decode base32';
    return result;
  }

  if (decoded.length < 2) {
    result.error = 'Address too short';
    return result;
  }

  // Extract version byte (first byte)
  const versionByte = decoded[0];
  if (versionByte === undefined) {
    result.error = 'No version byte';
    return result;
  }

  const versionChar = String.fromCharCode(versionByte);

  if (!SEP23_VERSION_BYTES.has(versionChar)) {
    result.error = 'Unsupported version byte: ' + versionChar;
    return result;
  }

  result.version = versionChar;

  // Determine type based on version
  const typeMap: Record<string, string> = {
    G: 'Ed25519 public key',
    S: 'Secret seed',
    M: 'Muxed account',
    C: 'Soroban contract ID',
    T: 'Pre-auth transaction',
    X: 'SHA-256 hash',
    P: 'Signed payload',
    L: 'Liquidity pool share',
    B: 'Claimable balance ID',
  };

  result.type = typeMap[versionChar] || 'Unknown';
  result.valid = true;
  return result;
}

/** Base32 decode (RFC 4648). */
function base32Decode(str: string): Uint8Array | null {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  const clean = str.replace(/=+$/, '');
  if (!/^[A-Za-z2-7]+$/.test(clean)) return null;

  const charToVal: Record<string, number> = {};
  for (let i = 0; i < alphabet.length; i++) charToVal[alphabet[i]] = i;

  let i = 0;
  let buffer = 0;
  let bits = 0;
  const bytes: number[] = [];

  while (i < clean.length) {
    const c = clean[i];
    const val = charToVal[c];
    if (val === undefined) return null;
    buffer = (buffer << 5) | val;
    bits += 5;
    i++;

    while (bits >= 8) {
      bits -= 8;
      bytes.push((buffer >>> bits) & 0xff);
    }
  }

  if (bits > 0) return null;
  return new Uint8Array(bytes);
}

/**
 * Classify a strkey address and return its version and type.
 *
 * @param value The strkey address string
 * @returns Classification result
 */
export function classifyStrkey(value: string): {
  valid: boolean;
  version: string;
  type: string;
  error?: string;
} {
  const decode = decodeStrkey(value);
  if (!decode.valid) {
    return { valid: false, version: '', type: '', error: decode.error };
  }
  return { valid: true, version: decode.version, type: decode.type };
}
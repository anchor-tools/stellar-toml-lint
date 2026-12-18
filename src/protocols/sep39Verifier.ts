/**
 * SEP-39 Signed-payload P-address validator.
 *
 * Decodes P... strkey addresses, validates Ed25519 key, payload length (1-64),
 * and CRC16-XModem checksum. Provides encoding and a CLI rule.
 *
 * @module sep39
 */

import type { Diagnostic, Rule } from '../types.js';

export const SEP39_RULE_PREFIX = 'sep39';

/** Decode result for a P... strkey address. */
export interface Sep39DecodeResult {
  valid: boolean;
  version: string;
  publicKey: string;
  payloadLength: number;
  payload: string;
  checksum: string;
  error?: string;
}

/** Encode a payload into a P... address. */
export function encodeSep39(publicKey: Uint8Array, payload: Uint8Array): string {
  if (publicKey.length !== 32) throw new Error('Public key must be 32 bytes');
  if (payload.length < 1 || payload.length > 64)
    throw new Error('Payload must be between 1 and 64 bytes');

  // Version byte 0xF0, then key, then 4-byte length, then payload, then CRC16
  const total = 1 + 32 + 4 + payload.length;
  const data = new Uint8Array(total);
  data[0] = 0xf0;
  data.set(publicKey, 1);
  // 4-byte big-endian length
  data[33] = (payload.length >> 24) & 0xff;
  data[34] = (payload.length >> 16) & 0xff;
  data[35] = (payload.length >> 8) & 0xff;
  data[36] = payload.length & 0xff;
  data.set(payload, 37);

  // CRC16-XModem
  const crc = crc16Xmodem(data);
  data[total - 2] = crc & 0xff;
  data[total - 1] = (crc >> 8) & 0xff;

  // Base32 encode
  return b32encode(data).toUpperCase();
}

/** Decode a P... address. */
export function decodeSep39(address: string): Sep39DecodeResult {
  const result: Sep39DecodeResult = {
    valid: false,
    version: '',
    publicKey: '',
    payloadLength: 0,
    payload: '',
    checksum: '',
    error: undefined,
  };

  if (typeof address !== 'string') {
    result.error = 'Address must be a string';
    return result;
  }

  const clean = address.trim();
  if (clean.length === 0) {
    result.error = 'Address is empty';
    return result;
  }

  // Base32 decode
  const decoded = b32decode(clean);
  if (decoded === null) {
    result.error = 'Failed to decode base32';
    return result;
  }

  if (decoded.length < 40 || decoded.length > 103) {
    result.error = 'Address length out of range';
    return result;
  }

  // Version byte must be 0xF0
  if (decoded[0] !== 0xf0) {
    result.error = 'Invalid version byte';
    return result;
  }

  result.version = 'P';

  // Public key bytes 1-32
  const pk = decoded.slice(1, 33);
  result.publicKey = b32encode(pk).toUpperCase();

  // Payload length bytes 33-36 big-endian
  const len =
    ((decoded[33] << 24) | (decoded[34] << 16) | (decoded[35] << 8) | decoded[36]) >>>
    0;
  result.payloadLength = len;

  if (len < 1 || len > 64) {
    result.error = 'Payload length out of range (1-64)';
    return result;
  }

  // Payload bytes starting at 37
  const payloadBytes = decoded.slice(37, 37 + len);
  result.payload = b32encode(payloadBytes).toUpperCase();

  // CRC16: last 2 bytes
  const expectedCrc =
    (decoded[decoded.length - 2] << 8) | decoded[decoded.length - 1];
  const computedCrc = crc16Xmodem(decoded.slice(0, decoded.length - 2));

  if (computedCrc !== expectedCrc) {
    result.error = 'Invalid CRC16-XModem checksum';
    return result;
  }

  result.checksum = zeroPadHex(computedCrc, 4);
  result.valid = true;
  return result;
}

/** Base32 encode (RFC 4648). */
function b32encode(bytes: Uint8Array): string {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  let result = '';
  let buffer = 0;
  let bits = 0;
  for (let i = 0; i < bytes.length; i++) {
    buffer = (buffer << 8) | bytes[i];
    bits += 8;
    while (bits >= 5) {
      result += alphabet[(buffer >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) {
    buffer <<= 5 - bits;
    result += alphabet[buffer & 31];
  }
  while (result.length % 8 !== 0) result += '=';
  return result;
}

/** Base32 decode (RFC 4648). */
function b32decode(str: string): Uint8Array | null {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  const clean = str.replace(/=+$/, '');
  if (!/^[A-Za-z2-7]+$/.test(clean)) return null;

  const v: Record<string, number> = {};
  for (let i = 0; i < alphabet.length; i++) v[alphabet[i]] = i;

  let i = 0;
  let buffer = 0;
  let bits = 0;
  const bytes: number[] = [];

  while (i < clean.length) {
    const c = clean[i];
    const val = v[c];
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

/** CRC16-XModem. */
function crc16Xmodem(data: Uint8Array): number {
  const table = new Uint16Array(256);
  for (let i = 0; i < 256; i++) {
    let crc = i << 8;
    for (let j = 0; j < 8; j++) {
      if (crc & 0x8000) crc = (crc << 1) ^ 0x1021;
      else crc = crc << 1;
    }
    table[i] = crc & 0xffff;
  }
  let crc = 0;
  for (let i = 0; i < data.length; i++) {
    crc = (table[crc >> 8] ^ (crc << 8)) & 0xffff;
    crc ^= data[i] & 0xff;
  }
  // Handle case where crc might be undefined if data is empty
  return crc !== undefined ? crc : 0;
}

/** Zero-pad hex to specified length. */
function zeroPadHex(value: number, len: number): string {
  const hex = value.toString(16).toUpperCase();
  return hex.padStart(len, '0');
}

/** Export the rule for stellar-toml-lint. */
export function createSep39Rule(): Rule {
  return {
    id: 'sep39/valid-payload',
    category: 'validators',
    severity: 'error',
    description: 'Validates SEP-39 P... signed-payload addresses',

    run(ctx) {
      const doc = ctx.doc as Record<string, unknown>;

      // Check VALIDATORS for ed25519_signed_payload
      if (doc.VALIDATORS && Array.isArray(doc.VALIDATORS)) {
        ;(doc.VALIDATORS as Record<string, unknown>[]).forEach(
          (v: Record<string, unknown>, i: number) => {
            if (v.ed25519_signed_payload && typeof v.ed25519_signed_payload === 'string') {
              const violations = validatePayloadLengthResult(
                decodeSep39(v.ed25519_signed_payload)
              );
              for (const dv of violations) {
                dv.path = dv.path
                  ? 'VALIDATORS[' + i + '].ed25519_signed_payload.' + dv.path.split('.').pop()
                  : 'VALIDATORS[' + i + '].ed25519_signed_payload';
                ctx.report(dv);
              }
            }
          },
        );
      }
    },
  };
}

/** Validate decode result and return diagnostics. */
function validatePayloadLengthResult(
  result: Sep39DecodeResult,
): Diagnostic[] {
  const diags: Diagnostic[] = [];
  if (result.payloadLength === 0) {
    diags.push({
      rule: SEP39_RULE_PREFIX + '/zero-payload',
      severity: 'error',
      category: 'validators',
      message: 'Payload length is zero',
      path: 'ed25519_signed_payload.payloadLength',
    });
  } else if (result.payloadLength > 64) {
    diags.push({
      rule: SEP39_RULE_PREFIX + '/payload-too-large',
      severity: 'error',
      category: 'validators',
      message: 'Payload length ' + result.payloadLength + ' exceeds max 64',
      path: 'ed25519_signed_payload.payloadLength',
    });
  }
  return diags;
}

/** Type export. */
export type { Rule };
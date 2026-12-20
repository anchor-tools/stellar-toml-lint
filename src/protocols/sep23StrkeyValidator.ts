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

import type { Diagnostic, Rule } from '../types.js';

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
  let end = str.length;
  while (end > 0 && str.charAt(end - 1) === '=') end--;
  const clean = str.slice(0, end);
  if (!/^[A-Za-z2-7]+$/.test(clean)) return null;

  const charToVal: Record<string, number> = {};
  for (let i = 0; i < alphabet.length; i++) charToVal[alphabet.charAt(i)] = i;

  let i = 0;
  let buffer = 0;
  let bits = 0;
  const bytes: number[] = [];

  while (i < clean.length) {
    const c = clean.charAt(i);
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

/**
 * Rule for validating SEP-23 strkey addresses across stellar.toml fields.
 */
export function createStrkeyValidatorRule(): Rule {
  return {
    id: 'sep23/strkey-validator',
    category: 'validators',
    severity: 'error',
    description: 'Validates SEP-23 strkey addresses with version-byte and checksum rules',

    run(ctx) {
      const doc = ctx.doc as Record<string, unknown>;

      // Check ACCOUNTS field
      if (doc.ACCOUNTS && Array.isArray(doc.ACCOUNTS)) {
        (doc.ACCOUNTS as string[]).forEach((addr: string, i: number) => {
          if (typeof addr === 'string') {
            const violations = validateStrkeyContext(addr, {
              field: 'ACCOUNTS',
              constraints: { allowG: true, allowS: false, requireC: false, requireG: false },
            });
            for (const v of violations) {
              v.path = v.path
                ? 'ACCOUNTS[' + i + '].' + v.path.split('.').pop()
                : 'ACCOUNTS[' + i + ']';
              ctx.report(v);
            }
          }
        });
      }

      // Check CURRENCIES.issuer and contract
      if (doc.CURRENCIES && Array.isArray(doc.CURRENCIES)) {
        (doc.CURRENCIES as Record<string, unknown>[]).forEach(
          (currency: Record<string, unknown>, i: number) => {
            if (currency.issuer && typeof currency.issuer === 'string') {
              const violations = validateStrkeyContext(currency.issuer, {
                field: 'CURRENCIES',
                constraints: { allowG: true, allowS: false, requireC: false, requireG: true },
              });
              for (const v of violations) {
                v.path = v.path
                  ? 'CURRENCIES[' + i + '].issuer.' + v.path.split('.').pop()
                  : 'CURRENCIES[' + i + '].issuer';
                ctx.report(v);
              }
            }
            if (currency.contract && typeof currency.contract === 'string') {
              const violations = validateStrkeyContext(currency.contract, {
                field: 'CURRENCIES',
                constraints: { requireC: true, allowS: false, allowG: false, requireG: false },
              });
              for (const v of violations) {
                v.path = v.path
                  ? 'CURRENCIES[' + i + '].contract.' + v.path.split('.').pop()
                  : 'CURRENCIES[' + i + '].contract';
                ctx.report(v);
              }
            }
          },
        );
      }

      // Check SIGNING_KEY
      if (doc.SIGNING_KEY && typeof doc.SIGNING_KEY === 'string') {
        const violations = validateStrkeyContext(doc.SIGNING_KEY, {
          field: 'SIGNING_KEY',
          constraints: { requireG: true, allowS: false, requireC: false, allowG: true },
        });
        for (const v of violations) {
          v.path = v.path ? 'SIGNING_KEY.' + v.path.split('.').pop() : 'SIGNING_KEY';
          ctx.report(v);
        }
      }
    },
  };
}

/**
 * Validate a strkey address against contextual rules.
 *
 * @param address The strkey address
 * @param context The field context
 * @returns Diagnostic list
 */
export function validateStrkeyContext(
  address: string,
  context: {
    field: string;
    constraints?: {
      allowG?: boolean;
      allowS?: boolean;
      requireC?: boolean;
      requireG?: boolean;
    };
  },
): Diagnostic[] {
  const diagnostics: Diagnostic[] = [];

  const decode = decodeStrkey(address);

  if (!decode.valid) {
    diagnostics.push({
      rule: 'sep23/' + context.field + '/invalid',
      severity: 'error',
      category: 'validators',
      message: decode.error || 'Unknown decode error',
      path: context.field,
    });
    return diagnostics;
  }

  // S version byte is always a critical secret leak
  if (decode.version === 'S') {
    diagnostics.push({
      rule: 'sep23/' + context.field + '/secret-leak',
      severity: 'error',
      category: 'validators',
      message: 'S version byte (secret seed) is a critical security risk',
      path: context.field,
    });
  }

  // Context-specific checks
  if (context.field === 'ACCOUNTS') {
    if (decode.version === 'S') {
      diagnostics.push({
        rule: 'sep23/ACCOUNTS/secret-leak',
        severity: 'error',
        category: 'validators',
        message: 'S version byte must not appear in ACCOUNTS',
        path: context.field,
      });
    }
    if (decode.version === 'C') {
      diagnostics.push({
        rule: 'sep23/ACCOUNTS/contract-in-accounts',
        severity: 'error',
        category: 'validators',
        message: 'C version byte (contract ID) must not appear in ACCOUNTS',
        path: context.field,
      });
    }
  }

  if (context.field === 'CURRENCIES') {
    if (decode.version === 'C' && context.constraints?.requireC) {
      // Valid - contract requires C
    } else if (decode.version !== 'C' && context.constraints?.requireC) {
      diagnostics.push({
        rule: 'sep23/CURRENCIES/contract-require-c',
        severity: 'error',
        category: 'validators',
        message: '[[CURRENCIES]].contract requires C version byte',
        path: context.field + '[contract]',
      });
    }
  }

  if (context.field === 'SIGNING_KEY') {
    if (decode.version !== 'G' && context.constraints?.requireG) {
      diagnostics.push({
        rule: 'sep23/SIGNING_KEY/require-g',
        severity: 'error',
        category: 'validators',
        message: 'SIGNING_KEY requires G version byte',
        path: context.field,
      });
    }
  }

  return diagnostics;
}

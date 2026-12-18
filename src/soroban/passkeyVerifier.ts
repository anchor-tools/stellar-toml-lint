/**
 * Soroban WebAuthn passkey (secp256r1) assertion verifier.
 *
 * Passkey smart wallets check a WebAuthn assertion inside `__check_auth` and
 * hand the P-256 signature to the `verify_sig_ecdsa_secp256r1` host function
 * (CAP-0051, protocol 21). The host function only proves the signature; every
 * WebAuthn binding around it is the contract's job, and the classic mistakes
 * are skipping the User Present flag, trusting any `rpIdHash`, not binding the
 * Soroban `signature_payload` into the challenge, and passing a high-S
 * signature that traps on-chain.
 *
 * Sources for the formats and constants used here:
 * - authenticatorData layout and flag bits: W3C Web Authentication Level 2,
 *   section 6.1 "Authenticator Data" (rpIdHash 32 bytes, flags 1 byte,
 *   signCount 4 bytes big-endian; UP = bit 0, UV = bit 2, BE = bit 3,
 *   BS = bit 4, AT = bit 6, ED = bit 7).
 * - clientDataJSON fields (`type`, `challenge`, `origin`) and the signed
 *   message `authenticatorData || SHA-256(clientDataJSON)`: same spec,
 *   sections 5.8.1 and 6.3.3.
 * - 64-byte `r || s` signature and 65-byte SEC-1 uncompressed public key:
 *   CAP-0051 (stellar-protocol/core/cap-0051.md).
 * - Low-S rule: rs-soroban-env `soroban-env-host/src/crypto/mod.rs`,
 *   `ecdsa_signature_from_bytes`, which rejects a signature whose `s` is not
 *   normalised to low form ("ECDSA signature 's' part is not normalized to low
 *   form").
 * - P-256 group order n: SEC 2 v2, section 2.4.2 (secp256r1).
 *
 * Verification uses Node's built-in `crypto` only. No native bindings.
 */
import {
  createHash,
  createPublicKey,
  verify as verifySignature,
  type KeyObject,
} from 'node:crypto';
import type { Diagnostic } from '../types.js';

export const PASSKEY_MALFORMED_RULE = 'soroban/passkey-malformed';
export const PASSKEY_RPID_MISMATCH_RULE = 'soroban/passkey-rpid-mismatch';
export const PASSKEY_USER_NOT_PRESENT_RULE = 'soroban/passkey-user-not-present';
export const PASSKEY_USER_NOT_VERIFIED_RULE = 'soroban/passkey-user-not-verified';
export const PASSKEY_CLIENT_TYPE_RULE = 'soroban/passkey-client-type';
export const PASSKEY_CHALLENGE_MISMATCH_RULE = 'soroban/passkey-challenge-mismatch';
export const PASSKEY_CHALLENGE_UNBOUND_RULE = 'soroban/passkey-challenge-unbound';
export const PASSKEY_ORIGIN_MISSING_RULE = 'soroban/passkey-origin-missing';
export const PASSKEY_ORIGIN_MISMATCH_RULE = 'soroban/passkey-origin-mismatch';
export const PASSKEY_HIGH_S_RULE = 'soroban/passkey-high-s';
export const PASSKEY_DER_SIGNATURE_RULE = 'soroban/passkey-der-signature';
export const PASSKEY_SIGNATURE_INVALID_RULE = 'soroban/passkey-signature-invalid';

export const PASSKEY_RULES = [
  PASSKEY_MALFORMED_RULE,
  PASSKEY_RPID_MISMATCH_RULE,
  PASSKEY_USER_NOT_PRESENT_RULE,
  PASSKEY_USER_NOT_VERIFIED_RULE,
  PASSKEY_CLIENT_TYPE_RULE,
  PASSKEY_CHALLENGE_MISMATCH_RULE,
  PASSKEY_CHALLENGE_UNBOUND_RULE,
  PASSKEY_ORIGIN_MISSING_RULE,
  PASSKEY_ORIGIN_MISMATCH_RULE,
  PASSKEY_HIGH_S_RULE,
  PASSKEY_DER_SIGNATURE_RULE,
  PASSKEY_SIGNATURE_INVALID_RULE,
] as const;

/** secp256r1 group order n (SEC 2 v2, section 2.4.2). */
export const P256_ORDER = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n;
/**
 * Largest `s` accepted as low form. n is odd, so floor(n / 2) is the exact
 * boundary: `s <= n / 2` is low, `s > n / 2` is high.
 */
export const P256_HALF_ORDER = P256_ORDER / 2n;

const AUTH_DATA_MIN_BYTES = 37;
const FLAG_UP = 0x01;
const FLAG_UV = 0x04;
const FLAG_BE = 0x08;
const FLAG_BS = 0x10;
const FLAG_AT = 0x40;
const FLAG_ED = 0x80;

/**
 * One WebAuthn assertion as a wallet would pass it to `__check_auth`.
 *
 * Binary fields accept hex (optionally `0x`-prefixed), base64 or base64url.
 * A value made only of an even number of hex digits is read as hex.
 */
export interface PasskeyAssertion {
  authenticatorData: string;
  clientDataJSON: string;
  /** 64-byte `r || s`, or an ASN.1 DER `ECDSA-Sig-Value`. */
  signature: string;
  /** 65-byte SEC-1 uncompressed P-256 public key (`0x04 || x || y`). */
  publicKey: string;
  /** The 32-byte Soroban `signature_payload` the challenge must carry. */
  signaturePayload?: string;
  /** The `HashIdPreimage` XDR whose SHA-256 is the `signature_payload`. */
  signaturePayloadPreimage?: string;
}

export interface PasskeyVerifierOptions {
  /** Relying-party id: the anchor home domain the passkey was registered for. */
  domain: string;
  /** Exact origin to require; otherwise an https origin on the domain or a subdomain. */
  expectedOrigin?: string;
  /** Report a missing UV flag as an error instead of a warning. */
  requireUserVerification?: boolean;
}

export interface AuthenticatorFlags {
  userPresent: boolean;
  userVerified: boolean;
  backupEligible: boolean;
  backupState: boolean;
  attestedCredentialData: boolean;
  extensionData: boolean;
}

export interface ParsedAuthenticatorData {
  rpIdHash: string;
  flags: AuthenticatorFlags;
  signCount: number;
}

export interface ParsedClientData {
  type: unknown;
  challenge: unknown;
  origin: unknown;
}

export interface SignatureInspection {
  format: 'raw' | 'der';
  r: string;
  s: string;
  lowS: boolean;
  /** The 64-byte low-S `r || s` hex to hand to `secp256r1_verify`. */
  compact: string;
}

export interface PasskeyVerificationResult {
  /** No error-severity diagnostics. */
  valid: boolean;
  diagnostics: Diagnostic[];
  authenticatorData?: ParsedAuthenticatorData;
  clientData?: ParsedClientData;
  signature?: SignatureInspection;
  /** P-256 verification result, or `undefined` when an input could not be parsed. */
  cryptographicallyValid?: boolean;
}

const sha256 = (bytes: Buffer | string): Buffer => createHash('sha256').update(bytes).digest();

/** Decodes hex, `0x`-hex, base64 or base64url. Throws on anything else. */
export function decodeBinary(value: string): Buffer {
  const trimmed = value.trim();
  const hex = trimmed.startsWith('0x') ? trimmed.slice(2) : trimmed;
  if (/^(?:[0-9a-fA-F]{2})+$/.test(hex)) return Buffer.from(hex, 'hex');
  if (!/^[A-Za-z0-9+/_-]*={0,2}$/.test(trimmed)) throw new Error('not hex or base64');
  return Buffer.from(trimmed.replace(/-/g, '+').replace(/_/g, '/'), 'base64');
}

export function parseAuthenticatorData(bytes: Buffer): ParsedAuthenticatorData {
  if (bytes.length < AUTH_DATA_MIN_BYTES) {
    throw new Error(`authenticatorData is ${bytes.length} bytes; at least 37 are required`);
  }
  const flags = bytes[32] as number;
  return {
    rpIdHash: bytes.subarray(0, 32).toString('hex'),
    flags: {
      userPresent: (flags & FLAG_UP) !== 0,
      userVerified: (flags & FLAG_UV) !== 0,
      backupEligible: (flags & FLAG_BE) !== 0,
      backupState: (flags & FLAG_BS) !== 0,
      attestedCredentialData: (flags & FLAG_AT) !== 0,
      extensionData: (flags & FLAG_ED) !== 0,
    },
    signCount: bytes.readUInt32BE(33),
  };
}

function toBigInt(bytes: Buffer): bigint {
  return BigInt(`0x${bytes.toString('hex')}`);
}

function toFixed32(value: bigint): Buffer {
  return Buffer.from(value.toString(16).padStart(64, '0'), 'hex');
}

/** Strict DER `SEQUENCE { INTEGER r, INTEGER s }` with short-form lengths only. */
export function parseDerSignature(der: Buffer): { r: bigint; s: bigint } {
  if (der[0] !== 0x30) throw new Error('DER signature must start with a SEQUENCE');
  const length = der[1] as number;
  if ((length & 0x80) !== 0) throw new Error('DER signature uses a long-form length');
  if (length !== der.length - 2) throw new Error('DER SEQUENCE length does not match');
  let offset = 2;
  const integer = (): bigint => {
    if (der[offset] !== 0x02) throw new Error('DER signature component is not an INTEGER');
    const size = der[offset + 1] as number;
    const body = der.subarray(offset + 2, offset + 2 + size);
    if (size === 0 || body.length !== size) throw new Error('DER INTEGER has a bad length');
    if (((body[0] as number) & 0x80) !== 0) throw new Error('DER INTEGER is negative');
    if (body[0] === 0x00 && size > 1 && ((body[1] as number) & 0x80) === 0) {
      throw new Error('DER INTEGER is not minimally encoded');
    }
    offset += 2 + size;
    return toBigInt(body);
  };
  const r = integer();
  const s = integer();
  if (offset !== der.length) throw new Error('DER signature has trailing bytes');
  return { r, s };
}

/** Encodes a 64-byte `r || s` signature as DER, for interop tests and tooling. */
export function encodeDerSignature(raw: Buffer): Buffer {
  const component = (bytes: Buffer): Buffer => {
    let start = 0;
    while (start < bytes.length - 1 && bytes[start] === 0) start++;
    let body = bytes.subarray(start);
    if (((body[0] as number) & 0x80) !== 0) body = Buffer.concat([Buffer.from([0]), body]);
    return Buffer.concat([Buffer.from([0x02, body.length]), body]);
  };
  const content = Buffer.concat([component(raw.subarray(0, 32)), component(raw.subarray(32, 64))]);
  return Buffer.concat([Buffer.from([0x30, content.length]), content]);
}

function publicKeyFromSec1(bytes: Buffer): KeyObject {
  if (bytes.length !== 65 || bytes[0] !== 0x04) {
    throw new Error('publicKey must be a 65-byte SEC-1 uncompressed point (0x04 || x || y)');
  }
  // createPublicKey validates that the point is on the curve.
  return createPublicKey({
    key: {
      kty: 'EC',
      crv: 'P-256',
      x: bytes.subarray(1, 33).toString('base64url'),
      y: bytes.subarray(33).toString('base64url'),
    },
    format: 'jwk',
  });
}

export class SorobanPasskeyVerifier {
  private readonly domain: string;
  private readonly expectedOrigin: string | undefined;
  private readonly requireUserVerification: boolean;

  constructor(options: PasskeyVerifierOptions) {
    this.domain = options.domain.trim().toLowerCase();
    if (this.domain === '') throw new Error('A relying-party domain is required.');
    this.expectedOrigin = options.expectedOrigin;
    this.requireUserVerification = options.requireUserVerification ?? false;
  }

  /** Reads a raw or DER signature and reports its low-S status. Throws when malformed. */
  inspectSignature(bytes: Buffer): SignatureInspection {
    let format: SignatureInspection['format'];
    let r: bigint;
    let s: bigint;
    if (bytes.length === 64) {
      format = 'raw';
      r = toBigInt(bytes.subarray(0, 32));
      s = toBigInt(bytes.subarray(32));
    } else if (bytes[0] === 0x30) {
      format = 'der';
      ({ r, s } = parseDerSignature(bytes));
    } else {
      throw new Error(`signature is ${bytes.length} bytes; expected 64-byte r||s or DER`);
    }
    if (r <= 0n || r >= P256_ORDER || s <= 0n || s >= P256_ORDER) {
      throw new Error('signature r and s must both be in [1, n - 1]');
    }
    const lowS = s <= P256_HALF_ORDER;
    const normalised = lowS ? s : P256_ORDER - s;
    return {
      format,
      r: r.toString(16).padStart(64, '0'),
      s: s.toString(16).padStart(64, '0'),
      lowS,
      compact: Buffer.concat([toFixed32(r), toFixed32(normalised)]).toString('hex'),
    };
  }

  verify(assertion: PasskeyAssertion): PasskeyVerificationResult {
    const diagnostics: Diagnostic[] = [];
    const report = (
      rule: string,
      severity: Diagnostic['severity'],
      message: string,
      suggestion: string,
      path: string,
    ): void => {
      diagnostics.push({
        rule,
        severity,
        category: 'security',
        message,
        suggestion,
        path,
      });
    };
    const malformed = (path: string, error: unknown): void =>
      report(
        PASSKEY_MALFORMED_RULE,
        'error',
        `Passkey ${path} could not be parsed: ${(error as Error).message}`,
        'Pass the raw WebAuthn assertion fields exactly as the authenticator returned them.',
        path,
      );
    const decode = (path: keyof PasskeyAssertion): Buffer | undefined => {
      const value = assertion[path];
      try {
        if (typeof value !== 'string') throw new Error('field is missing');
        return decodeBinary(value);
      } catch (error) {
        malformed(path, error);
        return undefined;
      }
    };

    const result: PasskeyVerificationResult = { valid: false, diagnostics };

    const authBytes = decode('authenticatorData');
    if (authBytes !== undefined) {
      try {
        result.authenticatorData = parseAuthenticatorData(authBytes);
      } catch (error) {
        malformed('authenticatorData', error);
      }
    }
    const authData = result.authenticatorData;
    if (authData !== undefined) {
      const expected = sha256(this.domain).toString('hex');
      if (authData.rpIdHash !== expected) {
        report(
          PASSKEY_RPID_MISMATCH_RULE,
          'error',
          `authenticatorData rpIdHash ${authData.rpIdHash} is not SHA-256("${this.domain}")`,
          `Reject the assertion unless rpIdHash equals ${expected}; a different relying party means a phishing origin.`,
          'authenticatorData.rpIdHash',
        );
      }
      if (!authData.flags.userPresent) {
        report(
          PASSKEY_USER_NOT_PRESENT_RULE,
          'error',
          'authenticatorData flags do not set User Present (UP, bit 0)',
          'Require the UP flag in __check_auth so a signature cannot be produced without a user gesture.',
          'authenticatorData.flags',
        );
      }
      if (!authData.flags.userVerified) {
        report(
          PASSKEY_USER_NOT_VERIFIED_RULE,
          this.requireUserVerification ? 'error' : 'warning',
          'authenticatorData flags do not set User Verified (UV, bit 2)',
          'Require UV for value-moving operations so the passkey PIN or biometric was checked.',
          'authenticatorData.flags',
        );
      }
    }

    const clientBytes = decode('clientDataJSON');
    if (clientBytes !== undefined) {
      try {
        const parsed: unknown = JSON.parse(clientBytes.toString('utf8'));
        if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) {
          throw new Error('clientDataJSON is not a JSON object');
        }
        const fields = parsed as Record<string, unknown>;
        result.clientData = {
          type: fields['type'],
          challenge: fields['challenge'],
          origin: fields['origin'],
        };
      } catch (error) {
        malformed('clientDataJSON', error);
      }
    }
    const client = result.clientData;
    if (client !== undefined) {
      if (client.type !== 'webauthn.get') {
        report(
          PASSKEY_CLIENT_TYPE_RULE,
          'error',
          `clientDataJSON type is ${JSON.stringify(client.type)}, not "webauthn.get"`,
          'Only accept assertions (webauthn.get); a registration ceremony response must never authorize a transaction.',
          'clientDataJSON.type',
        );
      }
      this.checkOrigin(client.origin, report);
      this.checkChallenge(assertion, client.challenge, report, malformed);
    }

    const signatureBytes = decode('signature');
    if (signatureBytes !== undefined) {
      try {
        result.signature = this.inspectSignature(signatureBytes);
      } catch (error) {
        malformed('signature', error);
      }
    }
    const signature = result.signature;
    if (signature !== undefined) {
      if (signature.format === 'der') {
        report(
          PASSKEY_DER_SIGNATURE_RULE,
          'warning',
          'Signature is ASN.1 DER; secp256r1_verify takes the 64-byte r||s form',
          `Convert the DER signature to compact form before calling the host function: ${signature.compact}`,
          'signature',
        );
      }
      if (!signature.lowS) {
        report(
          PASSKEY_HIGH_S_RULE,
          'error',
          'Signature s is greater than n/2; the secp256r1 host function rejects it and the transaction traps',
          `Normalise s to n - s before submitting. Low-S compact signature: ${signature.compact}`,
          'signature',
        );
      }
    }

    let publicKey: KeyObject | undefined;
    const keyBytes = decode('publicKey');
    if (keyBytes !== undefined) {
      try {
        publicKey = publicKeyFromSec1(keyBytes);
      } catch (error) {
        malformed('publicKey', error);
      }
    }

    if (authBytes !== undefined && authData !== undefined && clientBytes !== undefined) {
      if (signature !== undefined && publicKey !== undefined) {
        const message = Buffer.concat([authBytes, sha256(clientBytes)]);
        result.cryptographicallyValid = verifySignature(
          'sha256',
          message,
          { key: publicKey, dsaEncoding: 'ieee-p1363' },
          Buffer.from(`${signature.r}${signature.s}`, 'hex'),
        );
        if (!result.cryptographicallyValid) {
          report(
            PASSKEY_SIGNATURE_INVALID_RULE,
            'error',
            'P-256 signature does not verify over authenticatorData || SHA-256(clientDataJSON)',
            'Check that the public key is the registered credential and that no assertion byte was altered.',
            'signature',
          );
        }
      }
    }

    result.valid = !diagnostics.some((diagnostic) => diagnostic.severity === 'error');
    return result;
  }

  private checkOrigin(
    origin: unknown,
    report: (
      rule: string,
      severity: Diagnostic['severity'],
      m: string,
      s: string,
      p: string,
    ) => void,
  ): void {
    if (typeof origin !== 'string' || origin === '') {
      report(
        PASSKEY_ORIGIN_MISSING_RULE,
        'error',
        'clientDataJSON has no origin, so the assertion is not bound to the wallet site',
        'Reject assertions without an origin and compare it with the expected wallet origin.',
        'clientDataJSON.origin',
      );
      return;
    }
    let ok: boolean;
    if (this.expectedOrigin !== undefined) {
      ok = origin === this.expectedOrigin;
    } else {
      try {
        const url = new URL(origin);
        const host = url.hostname.toLowerCase();
        ok =
          url.protocol === 'https:' && (host === this.domain || host.endsWith(`.${this.domain}`));
      } catch {
        ok = false;
      }
    }
    if (!ok) {
      report(
        PASSKEY_ORIGIN_MISMATCH_RULE,
        'error',
        `clientDataJSON origin ${JSON.stringify(origin)} is not ${this.expectedOrigin ?? `an https origin on ${this.domain}`}`,
        'Pin the expected origin in __check_auth; a foreign origin is a phishing relay.',
        'clientDataJSON.origin',
      );
    }
  }

  private checkChallenge(
    assertion: PasskeyAssertion,
    challenge: unknown,
    report: (
      rule: string,
      severity: Diagnostic['severity'],
      m: string,
      s: string,
      p: string,
    ) => void,
    malformed: (path: string, error: unknown) => void,
  ): void {
    let payload: Buffer | undefined;
    try {
      if (assertion.signaturePayload !== undefined) {
        payload = decodeBinary(assertion.signaturePayload);
        if (payload.length !== 32) throw new Error(`expected 32 bytes, got ${payload.length}`);
      } else if (assertion.signaturePayloadPreimage !== undefined) {
        payload = sha256(decodeBinary(assertion.signaturePayloadPreimage));
      }
    } catch (error) {
      malformed('signaturePayload', error);
      return;
    }
    if (payload === undefined) {
      report(
        PASSKEY_CHALLENGE_UNBOUND_RULE,
        'warning',
        'No Soroban signature_payload was supplied, so the challenge binding was not checked',
        'Pass signaturePayload (hex) or signaturePayloadPreimage (XDR) to verify the challenge.',
        'clientDataJSON.challenge',
      );
      return;
    }
    const expected = payload.toString('base64url');
    if (challenge !== expected) {
      report(
        PASSKEY_CHALLENGE_MISMATCH_RULE,
        'error',
        'clientDataJSON challenge is not base64url(signature_payload) of this Soroban auth entry',
        `The contract must require challenge === "${expected}" so a signature for one auth entry cannot authorize another.`,
        'clientDataJSON.challenge',
      );
    }
  }
}

export function verifyPasskeyAssertion(
  assertion: PasskeyAssertion,
  options: PasskeyVerifierOptions,
): PasskeyVerificationResult {
  return new SorobanPasskeyVerifier(options).verify(assertion);
}

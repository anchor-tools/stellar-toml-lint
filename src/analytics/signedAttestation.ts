/**
 * Ed25519 JWS (RFC 7515 / EdDSA) signed compliance attestation receipt generator
 * and offline verifier.
 *
 * Supports Node's built-in Ed25519 crypto (PEM / JWK) as well as Stellar G.../S...
 * Strkey Ed25519 keypairs. Explicitly rejects non-EdDSA algorithms (`none`, `HS256`, etc.).
 */
import {
  createHash,
  createPrivateKey,
  createPublicKey,
  generateKeyPairSync,
  sign as cryptoSign,
  verify as cryptoVerify,
  type KeyObject,
} from 'node:crypto';
import { StrKey } from '@stellar/stellar-base';

export interface AttestationPayload {
  tomlSha256: string;
  linterVersion: string;
  preset: string;
  passed: boolean;
  errorCount: number;
  warningCount: number;
  issuedAt: string;
  expiresAt: string;
  subjectDomain: string;
}

export interface SignAttestationInput {
  tomlContent: string;
  linterVersion: string;
  preset: string;
  passed: boolean;
  errorCount: number;
  warningCount: number;
  subjectDomain: string;
  issuedAt?: string;
  expiresAt?: string;
  ttlSeconds?: number;
  privateKey: string | KeyObject;
}

export interface AttestationReceipt {
  jws: string;
  payload: AttestationPayload;
  publicKeyJwk: {
    kty: 'OKP';
    crv: 'Ed25519';
    x: string;
  };
  publicKeyStrkey: string;
}

export interface VerifyAttestationInput {
  jws: string;
  tomlContent: string;
  publicKey: string | KeyObject | { kty: string; crv: string; x: string };
  now?: Date;
}

export interface VerifyAttestationResult {
  valid: boolean;
  reason?: string;
  payload?: AttestationPayload;
}

// ASN.1 DER prefixes for raw 32-byte Ed25519 keys (RFC 8410)
const ED25519_PKCS8_PREFIX = Buffer.from('302e020100300506032b657004220420', 'hex');
const ED25519_SPKI_PREFIX = Buffer.from('302a300506032b6570032100', 'hex');

function base64UrlEncode(data: Buffer | string): string {
  const buf = typeof data === 'string' ? Buffer.from(data, 'utf8') : data;
  return buf.toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

function base64UrlDecode(str: string): Buffer {
  const normalized = str.replace(/-/g, '+').replace(/_/g, '/');
  const pad = normalized.length % 4 === 0 ? '' : '='.repeat(4 - (normalized.length % 4));
  return Buffer.from(normalized + pad, 'base64');
}

function sha256Hex(content: string): string {
  return createHash('sha256').update(content, 'utf8').digest('hex');
}

function resolvePrivateKey(input: string | KeyObject): KeyObject {
  if (typeof input !== 'string') {
    if (input.asymmetricKeyType !== 'ed25519') {
      throw new Error(`Expected Ed25519 private key, got ${String(input.asymmetricKeyType)}`);
    }
    return input;
  }

  const trimmed = input.trim();
  if (trimmed.startsWith('-----BEGIN')) {
    const key = createPrivateKey(trimmed);
    if (key.asymmetricKeyType !== 'ed25519') {
      throw new Error(`Expected Ed25519 private key, got ${String(key.asymmetricKeyType)}`);
    }
    return key;
  }

  if (trimmed.startsWith('{')) {
    const jwk = JSON.parse(trimmed) as Record<string, unknown>;
    const key = createPrivateKey({ key: jwk, format: 'jwk' });
    if (key.asymmetricKeyType !== 'ed25519') {
      throw new Error(`Expected Ed25519 private key, got ${String(key.asymmetricKeyType)}`);
    }
    return key;
  }

  if (StrKey.isValidEd25519SecretSeed(trimmed)) {
    const rawSeed = StrKey.decodeEd25519SecretSeed(trimmed);
    const der = Buffer.concat([ED25519_PKCS8_PREFIX, Buffer.from(rawSeed)]);
    return createPrivateKey({ key: der, format: 'der', type: 'pkcs8' });
  }

  throw new Error(
    'Unsupported private key format (expected Ed25519 PEM, JWK, or Stellar S... secret seed)',
  );
}

function resolvePublicKey(
  input: string | KeyObject | { kty: string; crv: string; x: string },
): KeyObject {
  if (typeof input !== 'string' && 'type' in input) {
    if (input.asymmetricKeyType !== 'ed25519') {
      throw new Error(`Expected Ed25519 public key, got ${String(input.asymmetricKeyType)}`);
    }
    return input;
  }

  if (typeof input === 'object') {
    const key = createPublicKey({ key: input, format: 'jwk' });
    if (key.asymmetricKeyType !== 'ed25519') {
      throw new Error(`Expected Ed25519 public key, got ${String(key.asymmetricKeyType)}`);
    }
    return key;
  }

  const trimmed = input.trim();
  if (trimmed.startsWith('-----BEGIN')) {
    const key = createPublicKey(trimmed);
    if (key.asymmetricKeyType !== 'ed25519') {
      throw new Error(`Expected Ed25519 public key, got ${String(key.asymmetricKeyType)}`);
    }
    return key;
  }

  if (trimmed.startsWith('{')) {
    const jwk = JSON.parse(trimmed) as Record<string, unknown>;
    const key = createPublicKey({ key: jwk, format: 'jwk' });
    if (key.asymmetricKeyType !== 'ed25519') {
      throw new Error(`Expected Ed25519 public key, got ${String(key.asymmetricKeyType)}`);
    }
    return key;
  }

  if (StrKey.isValidEd25519PublicKey(trimmed)) {
    const rawPub = StrKey.decodeEd25519PublicKey(trimmed);
    const der = Buffer.concat([ED25519_SPKI_PREFIX, Buffer.from(rawPub)]);
    return createPublicKey({ key: der, format: 'der', type: 'spki' });
  }

  throw new Error(
    'Unsupported public key format (expected Ed25519 PEM, JWK, or Stellar G... public key)',
  );
}

export class SignedAttestationEngine {
  /**
   * Generate a fresh Ed25519 keypair in PEM, JWK, and Stellar Strkey formats.
   */
  static generateKeyPair(): {
    privateKeyPem: string;
    publicKeyPem: string;
    publicKeyJwk: { kty: 'OKP'; crv: 'Ed25519'; x: string };
    publicKeyStrkey: string;
  } {
    const { privateKey, publicKey } = generateKeyPairSync('ed25519');
    const jwk = publicKey.export({ format: 'jwk' }) as { kty: 'OKP'; crv: 'Ed25519'; x: string };
    const rawPub = base64UrlDecode(jwk.x);
    return {
      privateKeyPem: privateKey.export({ format: 'pem', type: 'pkcs8' }).toString(),
      publicKeyPem: publicKey.export({ format: 'pem', type: 'spki' }).toString(),
      publicKeyJwk: { kty: 'OKP', crv: 'Ed25519', x: jwk.x },
      publicKeyStrkey: StrKey.encodeEd25519PublicKey(rawPub),
    };
  }

  /**
   * Sign a canonical compliance attestation payload as a compact RFC 7515 EdDSA JWS.
   */
  sign(input: SignAttestationInput): AttestationReceipt {
    const privKey = resolvePrivateKey(input.privateKey);
    const pubKey = createPublicKey(privKey);
    const pubJwk = pubKey.export({ format: 'jwk' }) as { kty: 'OKP'; crv: 'Ed25519'; x: string };
    const publicKeyStrkey = StrKey.encodeEd25519PublicKey(base64UrlDecode(pubJwk.x));

    const issuedDate = input.issuedAt ? new Date(input.issuedAt) : new Date();
    const ttlSeconds = input.ttlSeconds ?? 86400 * 30;
    const expiresDate = input.expiresAt
      ? new Date(input.expiresAt)
      : new Date(issuedDate.getTime() + ttlSeconds * 1000);

    const payload: AttestationPayload = {
      tomlSha256: sha256Hex(input.tomlContent),
      linterVersion: input.linterVersion,
      preset: input.preset,
      passed: input.passed,
      errorCount: input.errorCount,
      warningCount: input.warningCount,
      issuedAt: issuedDate.toISOString(),
      expiresAt: expiresDate.toISOString(),
      subjectDomain: input.subjectDomain,
    };

    const header = { alg: 'EdDSA', typ: 'JWT', crv: 'Ed25519' };
    const encodedHeader = base64UrlEncode(JSON.stringify(header));
    const encodedPayload = base64UrlEncode(JSON.stringify(payload));
    const signingInput = `${encodedHeader}.${encodedPayload}`;

    const signature = cryptoSign(null, Buffer.from(signingInput, 'utf8'), privKey);
    const jws = `${signingInput}.${base64UrlEncode(signature)}`;

    return {
      jws,
      payload,
      publicKeyJwk: { kty: 'OKP', crv: 'Ed25519', x: pubJwk.x },
      publicKeyStrkey,
    };
  }

  /**
   * Verify a compact RFC 7515 EdDSA JWS receipt offline against a stellar.toml file and public key.
   */
  verify(input: VerifyAttestationInput): VerifyAttestationResult {
    const parts = input.jws.trim().split('.');
    if (parts.length !== 3) {
      return { valid: false, reason: 'Malformed JWS: expected 3 dot-separated segments' };
    }

    const [encodedHeader, encodedPayload, encodedSig] = parts as [string, string, string];
    let header: Record<string, unknown>;
    try {
      header = JSON.parse(base64UrlDecode(encodedHeader).toString('utf8')) as Record<
        string,
        unknown
      >;
    } catch {
      return { valid: false, reason: 'Malformed JWS protected header' };
    }

    // Explicitly reject non-EdDSA algorithms (e.g. "none", "HS256").
    if (header.alg !== 'EdDSA') {
      return {
        valid: false,
        reason: `Rejected unsupported JWS algorithm "${String(header.alg)}": only EdDSA is permitted`,
      };
    }
    if (header.crv !== undefined && header.crv !== 'Ed25519') {
      return {
        valid: false,
        reason: `Rejected unsupported JWS curve "${String(header.crv)}": only Ed25519 is permitted`,
      };
    }

    let pubKey: KeyObject;
    try {
      pubKey = resolvePublicKey(input.publicKey);
    } catch (err) {
      return {
        valid: false,
        reason: err instanceof Error ? err.message : 'Invalid public key',
      };
    }

    const signingInput = `${encodedHeader}.${encodedPayload}`;
    const signature = base64UrlDecode(encodedSig);
    const sigOk = cryptoVerify(null, Buffer.from(signingInput, 'utf8'), pubKey, signature);
    if (!sigOk) {
      return { valid: false, reason: 'Invalid Ed25519 JWS signature' };
    }

    let payload: AttestationPayload;
    try {
      payload = JSON.parse(base64UrlDecode(encodedPayload).toString('utf8')) as AttestationPayload;
    } catch {
      return { valid: false, reason: 'Malformed JWS payload JSON' };
    }

    const nowMs = (input.now ?? new Date()).getTime();
    const expiresMs = Date.parse(payload.expiresAt);
    if (!Number.isFinite(expiresMs) || nowMs > expiresMs) {
      return {
        valid: false,
        reason: `Attestation receipt expired at ${payload.expiresAt}`,
        payload,
      };
    }

    const actualSha = sha256Hex(input.tomlContent);
    if (actualSha !== payload.tomlSha256) {
      return {
        valid: false,
        reason: `TOML SHA-256 mismatch: expected ${payload.tomlSha256}, got ${actualSha}`,
        payload,
      };
    }

    return { valid: true, payload };
  }
}

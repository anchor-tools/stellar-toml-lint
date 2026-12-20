/**
 * Release integrity verifier for standalone CLI binaries.
 *
 * Verifies two layers that protect a release artifact:
 *   1. A GNU `SHA256SUMS.txt` manifest signed with minisign (Ed25519, either
 *      the legacy unhashed format or the BLAKE2b-512 prehashed format).
 *   2. The target binary's streamed SHA-256 digest against its manifest entry,
 *      compared in constant time with `crypto.timingSafeEqual`.
 *
 * The verifier rejects malformed or truncated signatures, untrusted key IDs,
 * modified trusted comments, and checksum mismatches.
 */
import {
  createHash,
  createPublicKey,
  timingSafeEqual,
  verify as cryptoVerify,
  type KeyObject,
} from 'node:crypto';
import { open, readFile } from 'node:fs/promises';
import { basename } from 'node:path';

const MINISIGN_PUBLIC_KEY_BYTES = 42;
const MINISIGN_ED25519_SIGNATURE_BYTES = 74;
const MINISIGN_ED25519_SIGNATURE_LENGTH = 64;
const ED25519_SPKI_PREFIX = Buffer.from('302a300506032b6570032100', 'hex');
const UNTRUSTED_COMMENT_PREFIX = 'untrusted comment: ';
const TRUSTED_COMMENT_PREFIX = 'trusted comment: ';
const SHA256_HEX_PATTERN = /^[0-9a-f]{64}$/i;
const STREAM_CHUNK_BYTES = 64 * 1024;

export type MinisignSignatureAlgorithm = 'legacy' | 'prehashed';

export type MinisignVerificationStatus =
  | 'verified'
  | 'malformed-public-key'
  | 'malformed-signature'
  | 'unsupported-algorithm'
  | 'key-id-mismatch'
  | 'invalid-signature'
  | 'invalid-trusted-comment';

export interface MinisignPublicKey {
  /** Key ID as displayed by minisign (little-endian bytes, uppercase hex). */
  keyId: string;
  keyIdBytes: Buffer;
  publicKey: Buffer;
}

export interface MinisignSignature {
  algorithm: MinisignSignatureAlgorithm;
  keyId: string;
  keyIdBytes: Buffer;
  /** Raw 64-byte Ed25519 signature over the file (or its BLAKE2b prefix). */
  signature: Buffer;
  /** Raw 64-byte Ed25519 signature over signature || trusted comment. */
  globalSignature: Buffer;
  untrustedComment: string;
  trustedComment: string;
}

export interface MinisignVerificationResult {
  ok: boolean;
  status: MinisignVerificationStatus;
  algorithm?: MinisignSignatureAlgorithm;
  keyId?: string;
  expectedKeyId?: string;
  trustedComment?: string;
  fileSignatureValid: boolean;
  commentSignatureValid: boolean;
  error?: string;
}

export interface Sha256SumsEntry {
  digest: string;
  filename: string;
}

export type ChecksumStatus =
  | 'verified'
  | 'mismatch'
  | 'malformed-digest'
  | 'missing-entry'
  | 'ambiguous-entry'
  | 'malformed-manifest';

export interface ChecksumVerificationResult {
  ok: boolean;
  status: ChecksumStatus;
  file?: string;
  expectedSha256?: string;
  actualSha256?: string;
  error?: string;
}

export interface VerifyReleaseOptions {
  sumsPath: string;
  sigPath: string;
  pubkey: string;
  filePath: string;
}

export interface ReleaseVerificationReport {
  ok: boolean;
  file: string;
  signature: MinisignVerificationResult;
  checksum: ChecksumVerificationResult;
  signatureValid: boolean;
  checksumValid: boolean;
  keyId?: string;
  trustedComment?: string;
  algorithm?: MinisignSignatureAlgorithm;
  expectedSha256?: string;
  actualSha256?: string;
  errors: string[];
}

function keyIdFromBytes(bytes: Buffer): string {
  return Buffer.from(bytes).reverse().toString('hex').toUpperCase();
}

function decodeBase64Strict(source: string, expectedBytes: number, label: string): Buffer {
  const encoded = source.trim();
  if (encoded === '' || encoded.length % 4 !== 0 || !/^[A-Za-z0-9+/]+={0,2}$/.test(encoded)) {
    throw new Error(`${label} is not valid base64`);
  }
  const decoded = Buffer.from(encoded, 'base64');
  if (decoded.length !== expectedBytes) {
    throw new Error(`${label} is truncated or has an invalid length`);
  }
  return decoded;
}

/** Parses a minisign public key string (`RW...`) or public-key file contents. */
export function parseMinisignPublicKey(source: string): MinisignPublicKey {
  const lines = source
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter((line) => line !== '');
  const encoded = lines.at(-1);
  if (encoded === undefined) throw new Error('Minisign public key is empty');
  const decoded = decodeBase64Strict(encoded, MINISIGN_PUBLIC_KEY_BYTES, 'Minisign public key');
  const algorithm = decoded.subarray(0, 2).toString('latin1');
  if (algorithm !== 'Ed') {
    throw new Error('Unsupported minisign public key algorithm (expected Ed25519 "Ed")');
  }
  const keyIdBytes = Buffer.from(decoded.subarray(2, 10));
  const publicKey = Buffer.from(decoded.subarray(10, 42));
  return {
    keyId: keyIdFromBytes(keyIdBytes),
    keyIdBytes,
    publicKey,
  };
}

/** Parses a minisign `.minisig` detached signature file. */
export function parseMinisignSignature(source: string): MinisignSignature {
  const normalized = source.replace(/\r\n/g, '\n').replace(/\r/g, '\n');
  const lines = normalized.split('\n');
  while (lines.length > 0 && lines.at(-1) === '') lines.pop();
  if (lines.length !== 4) {
    throw new Error('Minisign signature file must contain exactly four lines');
  }
  const [untrustedLine, signatureLine, trustedLine, globalLine] = lines as [
    string,
    string,
    string,
    string,
  ];
  if (!untrustedLine.startsWith(UNTRUSTED_COMMENT_PREFIX)) {
    throw new Error('Untrusted comment line is missing the minisign prefix');
  }
  if (!trustedLine.startsWith(TRUSTED_COMMENT_PREFIX)) {
    throw new Error('Trusted comment line is missing the minisign prefix');
  }
  const trustedComment = trustedLine.slice(TRUSTED_COMMENT_PREFIX.length);
  if (
    trustedComment.split('').some((ch) => {
      const code = ch.charCodeAt(0);
      return code !== 0x09 && (code <= 0x1f || code === 0x7f);
    })
  ) {
    throw new Error('Trusted comment contains control characters');
  }

  const signatureBlob = decodeBase64Strict(
    signatureLine,
    MINISIGN_ED25519_SIGNATURE_BYTES,
    'Minisign signature',
  );
  const algorithmBytes = signatureBlob.subarray(0, 2).toString('latin1');
  let algorithm: MinisignSignatureAlgorithm;
  if (algorithmBytes === 'Ed') algorithm = 'legacy';
  else if (algorithmBytes === 'ED') algorithm = 'prehashed';
  else throw new Error('Unsupported minisign signature algorithm');

  const keyIdBytes = Buffer.from(signatureBlob.subarray(2, 10));
  const signature = Buffer.from(signatureBlob.subarray(10, 74));
  const globalSignature = decodeBase64Strict(
    globalLine,
    MINISIGN_ED25519_SIGNATURE_LENGTH,
    'Minisign global signature',
  );
  return {
    algorithm,
    keyId: keyIdFromBytes(keyIdBytes),
    keyIdBytes,
    signature,
    globalSignature,
    untrustedComment: untrustedLine.slice(UNTRUSTED_COMMENT_PREFIX.length),
    trustedComment,
  };
}

function publicKeyObject(publicKey: Buffer): KeyObject {
  return createPublicKey({
    key: Buffer.concat([ED25519_SPKI_PREFIX, publicKey]),
    format: 'der',
    type: 'spki',
  });
}

function verifyEd25519(key: KeyObject, message: Buffer, signature: Buffer): boolean {
  return cryptoVerify(null, message, key, signature);
}

function failure(
  status: MinisignVerificationStatus,
  error: string,
  fields: Partial<MinisignVerificationResult> = {},
): MinisignVerificationResult {
  return {
    ok: false,
    status,
    fileSignatureValid: false,
    commentSignatureValid: false,
    error,
    ...fields,
  };
}

function errorMessage(error: unknown): string {
  return String(error);
}

/** Verifies a minisign detached signature over an in-memory payload. */
export function verifyMinisignDetached(
  payload: Uint8Array | Buffer,
  signatureSource: string,
  publicKeySource: string,
): MinisignVerificationResult {
  let publicKey: MinisignPublicKey;
  try {
    publicKey = parseMinisignPublicKey(publicKeySource);
  } catch (error) {
    return failure('malformed-public-key', errorMessage(error));
  }

  let signature: MinisignSignature;
  try {
    signature = parseMinisignSignature(signatureSource);
  } catch (error) {
    return failure('malformed-signature', errorMessage(error));
  }

  const baseFields: Partial<MinisignVerificationResult> = {
    algorithm: signature.algorithm,
    keyId: signature.keyId,
    expectedKeyId: publicKey.keyId,
    trustedComment: signature.trustedComment,
  };

  if (!timingSafeEqual(signature.keyIdBytes, publicKey.keyIdBytes)) {
    return failure(
      'key-id-mismatch',
      `Signature key id ${signature.keyId} does not match public key ${publicKey.keyId}`,
      baseFields,
    );
  }

  const key = publicKeyObject(publicKey.publicKey);
  const message =
    signature.algorithm === 'prehashed'
      ? createHash('blake2b512').update(payload).digest()
      : Buffer.from(payload);
  if (!verifyEd25519(key, message, signature.signature)) {
    return failure('invalid-signature', 'Minisign file signature verification failed', baseFields);
  }

  const trustedMessage = Buffer.concat([
    signature.signature,
    Buffer.from(signature.trustedComment, 'utf8'),
  ]);
  if (!verifyEd25519(key, trustedMessage, signature.globalSignature)) {
    return failure(
      'invalid-trusted-comment',
      'Minisign trusted comment signature verification failed',
      { ...baseFields, fileSignatureValid: true },
    );
  }

  return {
    ok: true,
    status: 'verified',
    algorithm: signature.algorithm,
    keyId: signature.keyId,
    expectedKeyId: publicKey.keyId,
    trustedComment: signature.trustedComment,
    fileSignatureValid: true,
    commentSignatureValid: true,
  };
}

/** Parses a GNU `SHA256SUMS` manifest into entries. */
export function parseSha256Sums(source: string): Sha256SumsEntry[] {
  const entries: Sha256SumsEntry[] = [];
  const lines = source.replace(/\r\n/g, '\n').replace(/\r/g, '\n').split('\n');
  for (let index = 0; index < lines.length; index++) {
    const line = lines[index] as string;
    if (line.trim() === '' || line.startsWith('#')) continue;
    const match = /^([0-9a-fA-F]{64}) [ *](.+)$/.exec(line);
    if (match === null) {
      throw new Error(`Malformed SHA256SUMS line ${index + 1}`);
    }
    const digest = (match[1] as string).toLowerCase();
    let filename = match[2] as string;
    if (filename.startsWith('\\')) filename = filename.slice(1);
    entries.push({ digest, filename });
  }
  if (entries.length === 0) throw new Error('SHA256SUMS manifest contains no entries');
  return entries;
}

/** Streams a file through SHA-256 with bounded memory and returns the raw digest. */
export async function streamFileSha256(filePath: string): Promise<Buffer> {
  const handle = await open(filePath, 'r');
  const hash = createHash('sha256');
  const buffer = Buffer.allocUnsafe(STREAM_CHUNK_BYTES);
  try {
    while (true) {
      const { bytesRead } = await handle.read(buffer, 0, buffer.length, null);
      if (bytesRead === 0) break;
      hash.update(buffer.subarray(0, bytesRead));
    }
  } finally {
    await handle.close();
  }
  return hash.digest();
}

function selectSumsEntry(entries: Sha256SumsEntry[], filePath: string): Sha256SumsEntry[] {
  const normalizedTarget = filePath.replace(/\\/g, '/');
  const targetBase = basename(normalizedTarget);
  return entries.filter((entry) => {
    const normalizedName = entry.filename.replace(/^\.\//, '');
    return (
      normalizedName === normalizedTarget ||
      normalizedName === targetBase ||
      normalizedTarget.endsWith(`/${normalizedName}`)
    );
  });
}

/** Verifies a file's streamed SHA-256 digest against an expected hex digest. */
export async function verifyFileSha256(
  filePath: string,
  expectedSha256: string,
): Promise<ChecksumVerificationResult> {
  if (!SHA256_HEX_PATTERN.test(expectedSha256)) {
    return {
      ok: false,
      status: 'malformed-digest',
      file: filePath,
      error: 'Expected SHA-256 digest must be 64 hexadecimal characters',
    };
  }
  const expected = Buffer.from(expectedSha256, 'hex');
  const actual = await streamFileSha256(filePath);
  const matches = timingSafeEqual(expected, actual);
  return {
    ok: matches,
    status: matches ? 'verified' : 'mismatch',
    file: filePath,
    expectedSha256: expectedSha256.toLowerCase(),
    actualSha256: actual.toString('hex'),
    ...(matches ? {} : { error: 'SHA-256 checksum mismatch' }),
  };
}

/** Verifies signed GNU SHA256SUMS manifests and their target release binaries. */
export class ReleaseSignatureVerifier {
  parsePublicKey(source: string): MinisignPublicKey {
    return parseMinisignPublicKey(source);
  }

  parseSignature(source: string): MinisignSignature {
    return parseMinisignSignature(source);
  }

  parseSums(source: string): Sha256SumsEntry[] {
    return parseSha256Sums(source);
  }

  verifySignature(
    payload: Uint8Array | Buffer,
    signatureSource: string,
    publicKeySource: string,
  ): MinisignVerificationResult {
    return verifyMinisignDetached(payload, signatureSource, publicKeySource);
  }

  async hashFile(filePath: string): Promise<Buffer> {
    return streamFileSha256(filePath);
  }

  async verifyChecksum(
    filePath: string,
    expectedSha256: string,
  ): Promise<ChecksumVerificationResult> {
    return verifyFileSha256(filePath, expectedSha256);
  }

  async verifyRelease(options: VerifyReleaseOptions): Promise<ReleaseVerificationReport> {
    const sumsBytes = await readFile(options.sumsPath);
    const sigSource = await readFile(options.sigPath, 'utf8');
    const signature = this.verifySignature(sumsBytes, sigSource, options.pubkey);

    const errors: string[] = [];
    let checksum: ChecksumVerificationResult;
    try {
      const entries = parseSha256Sums(sumsBytes.toString('utf8'));
      const matches = selectSumsEntry(entries, options.filePath);
      if (matches.length === 0) {
        checksum = {
          ok: false,
          status: 'missing-entry',
          file: options.filePath,
          error: `SHA256SUMS has no entry for ${options.filePath}`,
        };
      } else if (matches.length > 1) {
        checksum = {
          ok: false,
          status: 'ambiguous-entry',
          file: options.filePath,
          error: `SHA256SUMS has multiple entries for ${options.filePath}`,
        };
      } else {
        const entry = matches[0] as Sha256SumsEntry;
        checksum = await this.verifyChecksum(options.filePath, entry.digest);
      }
    } catch (error) {
      checksum = {
        ok: false,
        status: 'malformed-manifest',
        file: options.filePath,
        error: errorMessage(error),
      };
    }

    if (!signature.ok && signature.error !== undefined) errors.push(signature.error);
    if (!checksum.ok && checksum.error !== undefined) errors.push(checksum.error);

    return {
      ok: signature.ok && checksum.ok,
      file: options.filePath,
      signature,
      checksum,
      signatureValid: signature.ok,
      checksumValid: checksum.ok,
      keyId: signature.keyId,
      trustedComment: signature.trustedComment,
      algorithm: signature.algorithm,
      expectedSha256: checksum.expectedSha256,
      actualSha256: checksum.actualSha256,
      errors,
    };
  }
}

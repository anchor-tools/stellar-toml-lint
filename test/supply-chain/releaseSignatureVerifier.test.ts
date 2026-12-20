import { generateKeyPairSync, createHash, sign as cryptoSign, type KeyObject } from 'node:crypto';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it, beforeEach, afterEach } from 'vitest';
import {
  ReleaseSignatureVerifier,
  parseMinisignPublicKey,
  parseMinisignSignature,
  parseSha256Sums,
  streamFileSha256,
  verifyFileSha256,
  type ChecksumStatus,
  type MinisignSignatureAlgorithm,
} from '../../src/supply-chain/releaseSignatureVerifier.js';

let dir: string;
beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), 'stellar-release-'));
});
afterEach(() => {
  rmSync(dir, { recursive: true, force: true });
});

function generateMinisignKeyPair() {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  const spki = publicKey.export({ type: 'spki', format: 'der' }) as Buffer;
  const rawPublicKey = spki.subarray(spki.length - 32);
  const keyIdBytes = Buffer.from([1, 2, 3, 4, 5, 6, 7, 8]);
  const publicKeyBlob = Buffer.concat([Buffer.from('Ed'), keyIdBytes, rawPublicKey]);
  return {
    privateKey,
    publicKey,
    rawPublicKey,
    keyIdBytes,
    publicKeyBase64: publicKeyBlob.toString('base64'),
    expectedKeyId: Buffer.from(keyIdBytes).reverse().toString('hex').toUpperCase(),
  };
}

function minisignSignature(
  data: Buffer,
  privateKey: KeyObject,
  keyIdBytes: Buffer,
  options: {
    algorithm?: MinisignSignatureAlgorithm;
    trustedComment?: string;
    untrustedComment?: string;
    tamperGlobalSig?: boolean;
  } = {},
): string {
  const algorithm = options.algorithm ?? 'legacy';
  const message = algorithm === 'prehashed' ? createHash('blake2b512').update(data).digest() : data;
  const signature = cryptoSign(null, message, privateKey) as Buffer;
  const trustedComment =
    options.trustedComment ?? 'timestamp:1700000000\tfile:release-binary\thashed';
  const globalMessage = Buffer.concat([signature, Buffer.from(trustedComment, 'utf8')]);
  const globalSignature = cryptoSign(null, globalMessage, privateKey) as Buffer;
  const globalSig = options.tamperGlobalSig
    ? Buffer.from([globalSignature[0]! ^ 0xff, ...globalSignature.subarray(1)])
    : globalSignature;
  const algBytes = algorithm === 'prehashed' ? Buffer.from('ED') : Buffer.from('Ed');
  const signatureBlob = Buffer.concat([algBytes, keyIdBytes, signature]);
  return (
    [
      `untrusted comment: ${options.untrustedComment ?? 'signature from minisign secret key'}`,
      signatureBlob.toString('base64'),
      `trusted comment: ${trustedComment}`,
      globalSig.toString('base64'),
    ].join('\n') + '\n'
  );
}

function parsePublicKeyHelper(base64: string) {
  return parseMinisignPublicKey(base64);
}

describe('minisign public key parsing', () => {
  const keypair = generateMinisignKeyPair();

  it('parses an Ed25519 public key', () => {
    const key = parsePublicKeyHelper(keypair.publicKeyBase64);
    expect(key.keyId).toBe(keypair.expectedKeyId);
    expect(key.keyIdBytes).toEqual(keypair.keyIdBytes);
    expect(key.publicKey).toEqual(keypair.rawPublicKey);
    expect(/^RW/.test(keypair.publicKeyBase64)).toBe(true);
  });

  it('parses a public key file that includes an untrusted comment', () => {
    const key = parsePublicKeyHelper(
      `untrusted comment: official key ${keypair.expectedKeyId}\n${keypair.publicKeyBase64}\n`,
    );
    expect(key.keyId).toBe(keypair.expectedKeyId);
    expect(key.publicKey).toEqual(keypair.rawPublicKey);
  });

  it('rejects empty, bad base64, wrong length and unsupported algorithms', () => {
    expect(() => parseMinisignPublicKey('')).toThrow('Minisign public key is empty');
    expect(() => parseMinisignPublicKey('!!!not-base64!!!')).toThrow('valid base64');
    expect(() => parseMinisignPublicKey(Buffer.alloc(40).toString('base64'))).toThrow(
      'invalid length',
    );
    const wrongAlg = Buffer.concat([
      Buffer.from('XX'),
      keypair.keyIdBytes,
      keypair.rawPublicKey,
    ]).toString('base64');
    expect(() => parseMinisignPublicKey(wrongAlg)).toThrow('Unsupported minisign public key');
  });
});

describe('minisign signature parsing', () => {
  const keypair = generateMinisignKeyPair();
  const data = Buffer.from('release artifact bytes');
  const signature = minisignSignature(data, keypair.privateKey, keypair.keyIdBytes);

  it('parses a legacy signature file', () => {
    const parsed = parseMinisignSignature(signature);
    expect(parsed.algorithm).toBe('legacy');
    expect(parsed.keyId).toBe(keypair.expectedKeyId);
    expect(parsed.signature.length).toBe(64);
    expect(parsed.globalSignature.length).toBe(64);
    expect(parsed.trustedComment).toContain('timestamp:1700000000');
  });

  it('parses a prehashed signature file', () => {
    const parsed = parseMinisignSignature(
      minisignSignature(data, keypair.privateKey, keypair.keyIdBytes, { algorithm: 'prehashed' }),
    );
    expect(parsed.algorithm).toBe('prehashed');
  });

  it('rejects truncated and malformed signature files', () => {
    expect(() => parseMinisignSignature(signature.split('\n').slice(0, 2).join('\n'))).toThrow(
      'exactly four lines',
    );
    expect(() =>
      parseMinisignSignature(
        [
          'untrusted comment: signature from minisign secret key',
          Buffer.alloc(74).toString('base64'),
          'trusted comment: timestamp:1\tfile:x',
          Buffer.alloc(64).toString('base64'),
          'extra line',
        ].join('\n'),
      ),
    ).toThrow('exactly four lines');
    expect(() =>
      parseMinisignSignature(
        [
          'not an untrusted comment',
          Buffer.alloc(74).toString('base64'),
          'trusted comment: timestamp:1\tfile:x',
          Buffer.alloc(64).toString('base64'),
        ].join('\n'),
      ),
    ).toThrow('Untrusted comment line is missing');
    expect(() =>
      parseMinisignSignature(
        [
          'untrusted comment: signature from minisign secret key',
          Buffer.alloc(74).toString('base64'),
          'not a trusted comment',
          Buffer.alloc(64).toString('base64'),
        ].join('\n'),
      ),
    ).toThrow('Trusted comment line is missing');
    expect(() =>
      parseMinisignSignature(
        [
          'untrusted comment: signature from minisign secret key',
          Buffer.alloc(74).toString('base64'),
          'trusted comment: bad\u0001comment',
          Buffer.alloc(64).toString('base64'),
        ].join('\n'),
      ),
    ).toThrow('control characters');
    expect(() =>
      parseMinisignSignature(
        [
          'untrusted comment: signature from minisign secret key',
          Buffer.alloc(74).toString('base64'),
          'trusted comment: bad\u007fcomment',
          Buffer.alloc(64).toString('base64'),
        ].join('\n'),
      ),
    ).toThrow('control characters');
    expect(() =>
      parseMinisignSignature(
        [
          'untrusted comment: signature from minisign secret key',
          '!!!invalid-base64!!!',
          'trusted comment: timestamp:1\tfile:x',
          Buffer.alloc(64).toString('base64'),
        ].join('\n'),
      ),
    ).toThrow('valid base64');
    expect(() =>
      parseMinisignSignature(
        [
          'untrusted comment: signature from minisign secret key',
          Buffer.alloc(1).toString('base64'),
          'trusted comment: timestamp:1\tfile:x',
          Buffer.alloc(64).toString('base64'),
        ].join('\n'),
      ),
    ).toThrow('invalid length');
    expect(() =>
      parseMinisignSignature(
        [
          'untrusted comment: signature from minisign secret key',
          Buffer.concat([
            Buffer.from('XX'),
            Buffer.from([1, 2, 3, 4, 5, 6, 7, 8]),
            Buffer.alloc(64),
          ]).toString('base64'),
          'trusted comment: timestamp:1\tfile:x',
          Buffer.alloc(64).toString('base64'),
        ].join('\n'),
      ),
    ).toThrow('Unsupported minisign signature algorithm');
    expect(() =>
      parseMinisignSignature(
        [
          'untrusted comment: signature from minisign secret key',
          '!!!invalid-base64!!!',
          'trusted comment: timestamp:1\tfile:x',
          Buffer.alloc(64).toString('base64'),
        ].join('\n'),
      ),
    ).toThrow('valid base64');
    expect(() =>
      parseMinisignSignature(
        [
          'untrusted comment: signature from minisign secret key',
          Buffer.concat([
            Buffer.from('Ed'),
            Buffer.from([1, 2, 3, 4, 5, 6, 7, 8]),
            Buffer.alloc(64),
          ]).toString('base64'),
          'trusted comment: timestamp:1\tfile:x',
          Buffer.alloc(63).toString('base64'),
        ].join('\n'),
      ),
    ).toThrow('invalid length');
  });
});

describe('minisign verification', () => {
  const keypair = generateMinisignKeyPair();
  const data = Buffer.from('release artifact bytes');

  it('verifies legacy and prehashed signatures', () => {
    for (const algorithm of ['legacy', 'prehashed'] as const) {
      const result = new ReleaseSignatureVerifier().verifySignature(
        data,
        minisignSignature(data, keypair.privateKey, keypair.keyIdBytes, { algorithm }),
        keypair.publicKeyBase64,
      );
      expect(result).toMatchObject({
        ok: true,
        status: 'verified',
        algorithm,
        keyId: keypair.expectedKeyId,
        expectedKeyId: keypair.expectedKeyId,
        fileSignatureValid: true,
        commentSignatureValid: true,
      });
      expect(result.trustedComment).toContain('timestamp:1700000000');
    }
  });

  it('rejects tampered payloads', () => {
    const tampered = Buffer.concat([data, Buffer.from([1])]);
    const result = new ReleaseSignatureVerifier().verifySignature(
      tampered,
      minisignSignature(data, keypair.privateKey, keypair.keyIdBytes),
      keypair.publicKeyBase64,
    );
    expect(result.ok).toBe(false);
    expect(result.status).toBe('invalid-signature');
    expect(result.fileSignatureValid).toBe(false);
    expect(result.error).toContain('verification failed');
  });

  it('rejects tampered trusted comments', () => {
    const lines = minisignSignature(data, keypair.privateKey, keypair.keyIdBytes).split('\n');
    const trustedIndex = lines.findIndex((line) => line.startsWith('trusted comment: '));
    lines[trustedIndex] = 'trusted comment: tampered';
    const result = new ReleaseSignatureVerifier().verifySignature(
      data,
      lines.join('\n'),
      keypair.publicKeyBase64,
    );
    expect(result.ok).toBe(false);
    expect(result.status).toBe('invalid-trusted-comment');
    expect(result.fileSignatureValid).toBe(true);
    expect(result.commentSignatureValid).toBe(false);
    expect(result.error).toContain('trusted comment');
  });

  it('rejects wrong key ids', () => {
    const other = generateMinisignKeyPair();
    other.keyIdBytes = Buffer.from([9, 8, 7, 6, 5, 4, 3, 2]);
    other.expectedKeyId = Buffer.from(other.keyIdBytes).reverse().toString('hex').toUpperCase();
    const signedWithOther = minisignSignature(data, other.privateKey, other.keyIdBytes);
    const result = new ReleaseSignatureVerifier().verifySignature(
      data,
      signedWithOther,
      keypair.publicKeyBase64,
    );
    expect(result.ok).toBe(false);
    expect(result.status).toBe('key-id-mismatch');
    expect(result.keyId).toBe(other.expectedKeyId);
    expect(result.expectedKeyId).toBe(keypair.expectedKeyId);
  });

  it('rejects invalid signatures with a matching key id but wrong key', () => {
    const wrongKey = generateMinisignKeyPair();
    const sameId = Buffer.concat([Buffer.from('Ed'), keypair.keyIdBytes, wrongKey.rawPublicKey]);
    const signedOfficial = minisignSignature(data, keypair.privateKey, keypair.keyIdBytes);
    const result = new ReleaseSignatureVerifier().verifySignature(
      data,
      signedOfficial,
      sameId.toString('base64'),
    );
    expect(result.ok).toBe(false);
    expect(result.status).toBe('invalid-signature');
    expect(result.keyId).toBe(keypair.expectedKeyId);
    expect(result.expectedKeyId).toBe(keypair.expectedKeyId);
  });

  it('reports malformed public keys and signatures', () => {
    const badKey = new ReleaseSignatureVerifier().verifySignature(
      data,
      minisignSignature(data, keypair.privateKey, keypair.keyIdBytes),
      'not-a-key',
    );
    expect(badKey.ok).toBe(false);
    expect(badKey.status).toBe('malformed-public-key');

    const badSig = new ReleaseSignatureVerifier().verifySignature(
      data,
      'not-a-signature-file',
      keypair.publicKeyBase64,
    );
    expect(badSig.ok).toBe(false);
    expect(badSig.status).toBe('malformed-signature');
  });
});

describe('SHA256SUMS parsing and streaming hashing', () => {
  it('parses GNU SHA256SUMS entries', () => {
    const emptyDigest = 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4646b9c2197f120a9c0321b15';
    const manifest = [
      `${emptyDigest}  empty.txt`,
      `${emptyDigest} *binary.bin`,
      '',
      '# comment line',
      emptyDigest + '  \\' + './odd name',
    ].join('\n');
    const entries = parseSha256Sums(manifest);
    expect(entries).toEqual([
      { digest: emptyDigest, filename: 'empty.txt' },
      { digest: emptyDigest, filename: 'binary.bin' },
      { digest: emptyDigest, filename: './odd name' },
    ]);
  });

  it('rejects malformed and empty manifests', () => {
    expect(() => parseSha256Sums('')).toThrow('contains no entries');
    expect(() => parseSha256Sums('not a manifest line')).toThrow('Malformed SHA256SUMS line 1');
    expect(() => parseSha256Sums('da39a3ee5e6b4b0d3255bfef95601890afd80709empty.txt')).toThrow(
      'Malformed SHA256SUMS line 1',
    );
  });

  it('streams small and large files with constant chunks', async () => {
    const small = join(dir, 'small.bin');
    writeFileSync(small, Buffer.from('streaming test bytes'));
    const smallDigest = createHash('sha256').update(readFileSync(small)).digest();
    expect(await streamFileSha256(small)).toEqual(smallDigest);

    const large = join(dir, 'large.bin');
    const chunks: Buffer[] = [];
    for (let i = 0; i < 1000; i++) chunks.push(Buffer.from(`chunk-${i}-`.repeat(100)));
    writeFileSync(large, Buffer.concat(chunks));
    expect(await streamFileSha256(large)).toEqual(
      createHash('sha256').update(Buffer.concat(chunks)).digest(),
    );
  });

  it('verifies and rejects checksums', async () => {
    const file = join(dir, 'file.bin');
    writeFileSync(file, Buffer.from('checksum target'));
    const fileContent = readFileSync(file);
    const expected = createHash('sha256').update(fileContent).digest('hex');
    const verified = await verifyFileSha256(file, expected);
    expect(verified).toMatchObject({
      ok: true,
      status: 'verified',
      file,
      expectedSha256: expected,
      actualSha256: expected,
    });
    expect(verified.error).toBeUndefined();

    const mismatch = await verifyFileSha256(file, '0'.repeat(64));
    expect(mismatch).toMatchObject({
      ok: false,
      status: 'mismatch',
      expectedSha256: '0'.repeat(64),
      actualSha256: expected,
    });
    expect(mismatch.error).toBe('SHA-256 checksum mismatch');

    const malformed = await verifyFileSha256(file, 'not-a-hex-digest');
    expect(malformed).toMatchObject({
      ok: false,
      status: 'malformed-digest' as ChecksumStatus,
      file,
    });
  });
});

describe('ReleaseSignatureVerifier wrappers', () => {
  const keypair = generateMinisignKeyPair();

  it('delegates parsing and verification', async () => {
    const verifier = new ReleaseSignatureVerifier();
    expect(verifier.parsePublicKey(keypair.publicKeyBase64).keyId).toBe(keypair.expectedKeyId);
    expect(
      verifier.parseSignature(
        minisignSignature(Buffer.from('x'), keypair.privateKey, keypair.keyIdBytes),
      ).algorithm,
    ).toBe('legacy');
    expect(
      verifier.parseSums('e3b0c44298fc1c149afbf4c8996fb92427ae41e4646b9c2197f120a9c0321b15  x\n'),
    ).toEqual([
      { digest: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4646b9c2197f120a9c0321b15', filename: 'x' },
    ]);
    const file = join(dir, 'wrapper.bin');
    writeFileSync(file, Buffer.from('wrapper bytes'));
    const fileDigest = createHash('sha256').update(readFileSync(file)).digest();
    expect(await verifier.hashFile(file)).toEqual(fileDigest);
    const checksum = await verifier.verifyChecksum(file, fileDigest.toString('hex'));
    expect(checksum.ok).toBe(true);
    const sig = verifier.verifySignature(
      Buffer.from('x'),
      minisignSignature(Buffer.from('x'), keypair.privateKey, keypair.keyIdBytes),
      keypair.publicKeyBase64,
    );
    expect(sig.ok).toBe(true);
  });
});

describe('verifyRelease', () => {
  const keypair = generateMinisignKeyPair();
  let binaryPath: string;
  let sumsPath: string;
  let sigPath: string;

  beforeEach(() => {
    binaryPath = join(dir, 'release-binaries', 'stellar-toml-lint-linux-x64');
    mkdirSync(join(dir, 'release-binaries'), { recursive: true });
    const binaryContent = Buffer.from('release binary payload');
    writeFileSync(binaryPath, binaryContent);
    const digest = createHash('sha256').update(binaryContent).digest('hex');
    sumsPath = join(dir, 'SHA256SUMS.txt');
    writeFileSync(sumsPath, `${digest}  stellar-toml-lint-linux-x64\n`);
    sigPath = join(dir, 'SHA256SUMS.txt.minisig');
    writeFileSync(
      sigPath,
      minisignSignature(readFileSync(sumsPath), keypair.privateKey, keypair.keyIdBytes),
    );
  });

  async function verify(
    overrides: { sumsPath?: string; sigPath?: string; pubkey?: string; filePath?: string } = {},
  ): Promise<ReturnType<ReleaseSignatureVerifier['verifyRelease']>> {
    return new ReleaseSignatureVerifier().verifyRelease({
      sumsPath: overrides.sumsPath ?? sumsPath,
      sigPath: overrides.sigPath ?? sigPath,
      pubkey: overrides.pubkey ?? keypair.publicKeyBase64,
      filePath: overrides.filePath ?? binaryPath,
    });
  }

  it('verifies a signed release binary', async () => {
    const report = await verify();
    expect(report.ok).toBe(true);
    expect(report.signatureValid).toBe(true);
    expect(report.checksumValid).toBe(true);
    expect(report.keyId).toBe(keypair.expectedKeyId);
    expect(report.algorithm).toBe('legacy');
    expect(report.trustedComment).toContain('timestamp:1700000000');
    expect(report.expectedSha256).toBe(report.actualSha256);
    expect(report.errors).toEqual([]);
    expect(report.signature.status).toBe('verified');
    expect(report.checksum.status).toBe('verified');
  });

  it('supports prehashed signatures', async () => {
    writeFileSync(
      sigPath,
      minisignSignature(readFileSync(sumsPath), keypair.privateKey, keypair.keyIdBytes, {
        algorithm: 'prehashed',
      }),
    );
    const report = await verify();
    expect(report.ok).toBe(true);
    expect(report.algorithm).toBe('prehashed');
  });

  it('rejects tampered binaries', async () => {
    writeFileSync(
      binaryPath,
      Buffer.concat([Buffer.from('release binary payload'), Buffer.from([1])]),
    );
    const report = await verify();
    expect(report.ok).toBe(false);
    expect(report.signatureValid).toBe(true);
    expect(report.checksumValid).toBe(false);
    expect(report.checksum.status).toBe('mismatch');
    expect(report.checksum.expectedSha256).toBeDefined();
    expect(report.checksum.actualSha256).toBeDefined();
    expect(report.errors.join(' ')).toContain('checksum');
  });

  it('rejects tampered trusted comments', async () => {
    const goodLines = minisignSignature(
      readFileSync(sumsPath),
      keypair.privateKey,
      keypair.keyIdBytes,
    ).split('\n');
    const trustedIndex = goodLines.findIndex((line) => line.startsWith('trusted comment: '));
    goodLines[trustedIndex] = 'trusted comment: tampered comment';
    writeFileSync(sigPath, goodLines.join('\n'));
    const report = await verify();
    expect(report.ok).toBe(false);
    expect(report.signatureValid).toBe(false);
    expect(report.signature.status).toBe('invalid-trusted-comment');
    expect(report.checksumValid).toBe(true);
    expect(report.errors.join(' ')).toContain('trusted comment');
  });

  it('rejects wrong public keys', async () => {
    const wrongKey = generateMinisignKeyPair();
    const wrongKeyIdBytes = Buffer.from([9, 8, 7, 6, 5, 4, 3, 2]);
    const wrongPubkey = Buffer.concat([
      Buffer.from('Ed'),
      wrongKeyIdBytes,
      wrongKey.rawPublicKey,
    ]).toString('base64');
    const report = await verify({ pubkey: wrongPubkey });
    expect(report.ok).toBe(false);
    expect(report.signatureValid).toBe(false);
    expect(report.signature.status).toBe('key-id-mismatch');
    expect(report.checksumValid).toBe(true);
  });

  it('rejects malformed manifests and missing or ambiguous entries', async () => {
    writeFileSync(sumsPath, 'not a checksum manifest\n');
    writeFileSync(
      sigPath,
      minisignSignature(readFileSync(sumsPath), keypair.privateKey, keypair.keyIdBytes),
    );
    let report = await verify();
    expect(report.ok).toBe(false);
    expect(report.signatureValid).toBe(true);
    expect(report.checksum.status).toBe('malformed-manifest');

    writeFileSync(
      sumsPath,
      `${createHash('sha256').update(Buffer.from('other')).digest('hex')}  other.bin\n`,
    );
    writeFileSync(
      sigPath,
      minisignSignature(readFileSync(sumsPath), keypair.privateKey, keypair.keyIdBytes),
    );
    report = await verify();
    expect(report.ok).toBe(false);
    expect(report.checksum.status).toBe('missing-entry');

    const digest = createHash('sha256').update(readFileSync(binaryPath)).digest('hex');
    writeFileSync(
      sumsPath,
      `${digest}  stellar-toml-lint-linux-x64\n${digest}  stellar-toml-lint-linux-x64\n`,
    );
    writeFileSync(
      sigPath,
      minisignSignature(readFileSync(sumsPath), keypair.privateKey, keypair.keyIdBytes),
    );
    report = await verify();
    expect(report.ok).toBe(false);
    expect(report.checksum.status).toBe('ambiguous-entry');
  });

  it('matches manifest entries by full relative path, base name and directory suffix', async () => {
    const digest = createHash('sha256').update(readFileSync(binaryPath)).digest('hex');
    const normalizedTarget = binaryPath.replace(/\\/g, '/');

    writeFileSync(sumsPath, `${digest}  ./stellar-toml-lint-linux-x64\n`);
    writeFileSync(
      sigPath,
      minisignSignature(readFileSync(sumsPath), keypair.privateKey, keypair.keyIdBytes),
    );
    expect((await verify()).ok).toBe(true);

    writeFileSync(sumsPath, `${digest}  ${normalizedTarget}\n`);
    writeFileSync(
      sigPath,
      minisignSignature(readFileSync(sumsPath), keypair.privateKey, keypair.keyIdBytes),
    );
    expect((await verify()).ok).toBe(true);

    writeFileSync(sumsPath, `${digest}  release-binaries/stellar-toml-lint-linux-x64\n`);
    writeFileSync(
      sigPath,
      minisignSignature(readFileSync(sumsPath), keypair.privateKey, keypair.keyIdBytes),
    );
    expect((await verify()).ok).toBe(true);
  });

  it('rejects a tampered global signature', async () => {
    const signed = minisignSignature(
      readFileSync(sumsPath),
      keypair.privateKey,
      keypair.keyIdBytes,
      {
        tamperGlobalSig: true,
      },
    );
    writeFileSync(sigPath, signed);
    const report = await verify();
    expect(report.ok).toBe(false);
    expect(report.signatureValid).toBe(false);
    expect(report.signature.status).toBe('invalid-trusted-comment');
    expect(report.checksumValid).toBe(true);
  });
});

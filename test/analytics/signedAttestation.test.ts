import { describe, expect, it } from 'vitest';
import { Keypair } from '@stellar/stellar-base';
import { SignedAttestationEngine } from '../../src/analytics/signedAttestation.js';

const SAMPLE_TOML = `VERSION = "2.0.0"\nNETWORK_PASSPHRASE = "Public Global Stellar Network ; September 2015"\n`;

describe('SignedAttestationEngine', () => {
  const engine = new SignedAttestationEngine();

  it('signs and verifies a valid Ed25519 JWS receipt using PEM, JWK, and Stellar Strkey public keys', () => {
    const kp = SignedAttestationEngine.generateKeyPair();
    const receipt = engine.sign({
      tomlContent: SAMPLE_TOML,
      linterVersion: '0.1.0',
      preset: 'strict',
      passed: true,
      errorCount: 0,
      warningCount: 0,
      subjectDomain: 'anchor.example',
      issuedAt: '2026-06-15T12:00:00.000Z',
      ttlSeconds: 3600,
      privateKey: kp.privateKeyPem,
    });

    expect(receipt.jws.split('.')).toHaveLength(3);
    expect(receipt.payload.subjectDomain).toBe('anchor.example');
    expect(receipt.publicKeyStrkey.startsWith('G')).toBe(true);

    const now = new Date('2026-06-15T12:30:00.000Z');
    expect(
      engine.verify({ jws: receipt.jws, tomlContent: SAMPLE_TOML, publicKey: kp.publicKeyPem, now })
        .valid,
    ).toBe(true);
    expect(
      engine.verify({ jws: receipt.jws, tomlContent: SAMPLE_TOML, publicKey: kp.publicKeyJwk, now })
        .valid,
    ).toBe(true);
    expect(
      engine.verify({
        jws: receipt.jws,
        tomlContent: SAMPLE_TOML,
        publicKey: JSON.stringify(kp.publicKeyJwk),
        now,
      }).valid,
    ).toBe(true);
    expect(
      engine.verify({
        jws: receipt.jws,
        tomlContent: SAMPLE_TOML,
        publicKey: kp.publicKeyStrkey,
        now,
      }).valid,
    ).toBe(true);
  });

  it('signs with a Stellar S... secret seed and verifies with its G... public key', () => {
    const stellarKp = Keypair.random();
    const receipt = engine.sign({
      tomlContent: SAMPLE_TOML,
      linterVersion: '0.1.0',
      preset: 'default',
      passed: true,
      errorCount: 0,
      warningCount: 1,
      subjectDomain: 'stellar.example',
      privateKey: stellarKp.secret(),
    });

    expect(receipt.publicKeyStrkey).toBe(stellarKp.publicKey());
    const result = engine.verify({
      jws: receipt.jws,
      tomlContent: SAMPLE_TOML,
      publicKey: stellarKp.publicKey(),
    });
    expect(result.valid).toBe(true);
    expect(result.payload?.warningCount).toBe(1);
  });

  it('rejects tampered payloads, modified TOML files, expired receipts, and wrong public keys', () => {
    const kp1 = SignedAttestationEngine.generateKeyPair();
    const kp2 = SignedAttestationEngine.generateKeyPair();

    const receipt = engine.sign({
      tomlContent: SAMPLE_TOML,
      linterVersion: '0.1.0',
      preset: 'strict',
      passed: true,
      errorCount: 0,
      warningCount: 0,
      subjectDomain: 'anchor.example',
      issuedAt: '2026-06-15T12:00:00.000Z',
      expiresAt: '2026-06-15T13:00:00.000Z',
      privateKey: kp1.privateKeyPem,
    });

    const validTime = new Date('2026-06-15T12:30:00.000Z');

    // Wrong public key
    const wrongKey = engine.verify({
      jws: receipt.jws,
      tomlContent: SAMPLE_TOML,
      publicKey: kp2.publicKeyPem,
      now: validTime,
    });
    expect(wrongKey.valid).toBe(false);
    expect(wrongKey.reason).toContain('Invalid Ed25519 JWS signature');

    // Tampered payload
    const [hdr, , sig] = receipt.jws.split('.');
    const tamperedPayload = Buffer.from(
      JSON.stringify({ ...receipt.payload, passed: false }),
      'utf8',
    ).toString('base64url');
    const tampered = engine.verify({
      jws: `${hdr}.${tamperedPayload}.${sig}`,
      tomlContent: SAMPLE_TOML,
      publicKey: kp1.publicKeyPem,
      now: validTime,
    });
    expect(tampered.valid).toBe(false);

    // Modified TOML file
    const modifiedToml = engine.verify({
      jws: receipt.jws,
      tomlContent: `${SAMPLE_TOML}# modified\n`,
      publicKey: kp1.publicKeyPem,
      now: validTime,
    });
    expect(modifiedToml.valid).toBe(false);
    expect(modifiedToml.reason).toContain('TOML SHA-256 mismatch');

    // Expired receipt
    const expired = engine.verify({
      jws: receipt.jws,
      tomlContent: SAMPLE_TOML,
      publicKey: kp1.publicKeyPem,
      now: new Date('2026-06-15T14:00:00.000Z'),
    });
    expect(expired.valid).toBe(false);
    expect(expired.reason).toContain('expired');
  });

  it('explicitly rejects non-EdDSA algorithms (none, HS256) and malformed JWS tokens', () => {
    const kp = SignedAttestationEngine.generateKeyPair();
    const payloadB64 = Buffer.from(JSON.stringify({ subjectDomain: 'x' }), 'utf8').toString(
      'base64url',
    );

    for (const alg of ['none', 'HS256', 'RS256']) {
      const hdrB64 = Buffer.from(JSON.stringify({ alg, typ: 'JWT' }), 'utf8').toString('base64url');
      const res = engine.verify({
        jws: `${hdrB64}.${payloadB64}.sig`,
        tomlContent: SAMPLE_TOML,
        publicKey: kp.publicKeyPem,
      });
      expect(res.valid).toBe(false);
      expect(res.reason).toContain('Rejected unsupported JWS algorithm');
    }

    const badCurveHdr = Buffer.from(
      JSON.stringify({ alg: 'EdDSA', crv: 'Ed448' }),
      'utf8',
    ).toString('base64url');
    const badCurve = engine.verify({
      jws: `${badCurveHdr}.${payloadB64}.sig`,
      tomlContent: SAMPLE_TOML,
      publicKey: kp.publicKeyPem,
    });
    expect(badCurve.valid).toBe(false);
    expect(badCurve.reason).toContain('Rejected unsupported JWS curve');

    expect(
      engine.verify({ jws: 'not-a-jws', tomlContent: SAMPLE_TOML, publicKey: kp.publicKeyPem })
        .valid,
    ).toBe(false);

    expect(
      engine.verify({
        jws: '!!!.!!!.!!!',
        tomlContent: SAMPLE_TOML,
        publicKey: kp.publicKeyPem,
      }).valid,
    ).toBe(false);

    expect(() =>
      engine.sign({
        tomlContent: SAMPLE_TOML,
        linterVersion: '0.1.0',
        preset: 'default',
        passed: true,
        errorCount: 0,
        warningCount: 0,
        subjectDomain: 'anchor.example',
        privateKey: 'invalid-key',
      }),
    ).toThrow(/Unsupported private key format/);
  });
});

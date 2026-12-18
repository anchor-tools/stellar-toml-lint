import { createHash, generateKeyPairSync, sign, type KeyObject } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import {
  P256_HALF_ORDER,
  P256_ORDER,
  PASSKEY_CHALLENGE_MISMATCH_RULE,
  PASSKEY_CHALLENGE_UNBOUND_RULE,
  PASSKEY_CLIENT_TYPE_RULE,
  PASSKEY_DER_SIGNATURE_RULE,
  PASSKEY_HIGH_S_RULE,
  PASSKEY_MALFORMED_RULE,
  PASSKEY_ORIGIN_MISMATCH_RULE,
  PASSKEY_ORIGIN_MISSING_RULE,
  PASSKEY_RPID_MISMATCH_RULE,
  PASSKEY_SIGNATURE_INVALID_RULE,
  PASSKEY_USER_NOT_PRESENT_RULE,
  PASSKEY_USER_NOT_VERIFIED_RULE,
  SorobanPasskeyVerifier,
  decodeBinary,
  encodeDerSignature,
  parseAuthenticatorData,
  parseDerSignature,
  verifyPasskeyAssertion,
  type PasskeyAssertion,
} from '../../src/soroban/passkeyVerifier.js';

const DOMAIN = 'wallet.example.com';
const ORIGIN = `https://${DOMAIN}`;
/** A synthetic 32-byte Soroban `signature_payload`, never a real network hash. */
const PAYLOAD = createHash('sha256').update('synthetic soroban auth entry').digest();

const b64url = (bytes: Buffer): string => bytes.toString('base64url');
const sha256 = (bytes: Buffer | string): Buffer => createHash('sha256').update(bytes).digest();

function bigintToBytes(value: bigint): Buffer {
  return Buffer.from(value.toString(16).padStart(64, '0'), 'hex');
}

interface Fixture {
  privateKey: KeyObject;
  publicKey: Buffer;
}

function keypair(): Fixture {
  const { privateKey, publicKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const jwk = publicKey.export({ format: 'jwk' });
  const x = Buffer.from(jwk.x as string, 'base64url');
  const y = Buffer.from(jwk.y as string, 'base64url');
  return { privateKey, publicKey: Buffer.concat([Buffer.from([0x04]), x, y]) };
}

function authData(options: { rpId?: string; flags?: number; signCount?: number } = {}): Buffer {
  const counter = Buffer.alloc(4);
  counter.writeUInt32BE(options.signCount ?? 7);
  return Buffer.concat([
    sha256(options.rpId ?? DOMAIN),
    Buffer.from([options.flags ?? 0x05]),
    counter,
  ]);
}

function clientData(fields: Record<string, unknown> = {}): Buffer {
  return Buffer.from(
    JSON.stringify({ type: 'webauthn.get', challenge: b64url(PAYLOAD), origin: ORIGIN, ...fields }),
  );
}

/** Signs like an authenticator, then forces the signature into low-S or high-S form. */
function signAssertion(
  fixture: Fixture,
  data: Buffer,
  client: Buffer,
  form: 'low' | 'high' = 'low',
): Buffer {
  const raw = sign('sha256', Buffer.concat([data, sha256(client)]), {
    key: fixture.privateKey,
    dsaEncoding: 'ieee-p1363',
  });
  const r = raw.subarray(0, 32);
  let s = BigInt(`0x${raw.subarray(32).toString('hex')}`);
  const isLow = s <= P256_HALF_ORDER;
  if ((form === 'low' && !isLow) || (form === 'high' && isLow)) s = P256_ORDER - s;
  return Buffer.concat([r, bigintToBytes(s)]);
}

function assertion(
  fixture: Fixture,
  overrides: Partial<Record<'data' | 'client', Buffer>> = {},
  form: 'low' | 'high' = 'low',
): PasskeyAssertion {
  const data = overrides.data ?? authData();
  const client = overrides.client ?? clientData();
  return {
    authenticatorData: b64url(data),
    clientDataJSON: b64url(client),
    signature: b64url(signAssertion(fixture, data, client, form)),
    publicKey: fixture.publicKey.toString('hex'),
    signaturePayload: PAYLOAD.toString('hex'),
  };
}

const rules = (result: { diagnostics: { rule: string }[] }): string[] =>
  result.diagnostics.map((diagnostic) => diagnostic.rule);

describe('P-256 curve constants', () => {
  it('uses the SEC 2 secp256r1 group order and its exact floor half', () => {
    expect(P256_ORDER).toBe(0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n);
    expect(P256_HALF_ORDER).toBe(P256_ORDER / 2n);
    expect(P256_HALF_ORDER * 2n + 1n).toBe(P256_ORDER);
  });
});

describe('SorobanPasskeyVerifier', () => {
  const fixture = keypair();

  it('accepts a well-formed passkey assertion bound to the Soroban payload', () => {
    const result = verifyPasskeyAssertion(assertion(fixture), { domain: DOMAIN });
    expect(result.diagnostics).toEqual([]);
    expect(result.valid).toBe(true);
    expect(result.cryptographicallyValid).toBe(true);
    expect(result.authenticatorData).toMatchObject({
      flags: { userPresent: true, userVerified: true },
      signCount: 7,
    });
    expect(result.clientData).toMatchObject({ type: 'webauthn.get', origin: ORIGIN });
    expect(result.signature?.format).toBe('raw');
    expect(result.signature?.lowS).toBe(true);
    expect(result.signature?.compact).toHaveLength(128);
  });

  it('derives the payload from a signature_payload preimage when no hash is given', () => {
    const preimage = Buffer.from('synthetic HashIdPreimage xdr bytes');
    const payload = sha256(preimage);
    const client = clientData({ challenge: b64url(payload) });
    const input = assertion(fixture, { client });
    delete input.signaturePayload;
    input.signaturePayloadPreimage = preimage.toString('base64');
    expect(new SorobanPasskeyVerifier({ domain: DOMAIN }).verify(input).valid).toBe(true);
  });

  it('flags an rpIdHash that does not hash the anchor home domain', () => {
    const input = assertion(fixture, { data: authData({ rpId: 'evil.example.net' }) });
    const result = verifyPasskeyAssertion(input, { domain: DOMAIN });
    expect(rules(result)).toEqual([PASSKEY_RPID_MISMATCH_RULE]);
    expect(result.valid).toBe(false);
    // The signature itself is fine: the phishing signal is the relying party, not the crypto.
    expect(result.cryptographicallyValid).toBe(true);
  });

  it('flags a missing User Present bit and a missing User Verified bit', () => {
    const input = assertion(fixture, { data: authData({ flags: 0x00 }) });
    const result = verifyPasskeyAssertion(input, { domain: DOMAIN });
    expect(rules(result)).toEqual([PASSKEY_USER_NOT_PRESENT_RULE, PASSKEY_USER_NOT_VERIFIED_RULE]);
    expect(result.diagnostics[1]?.severity).toBe('warning');
  });

  it('escalates missing user verification to an error when it is required', () => {
    const input = assertion(fixture, { data: authData({ flags: 0x01 }) });
    const result = verifyPasskeyAssertion(input, {
      domain: DOMAIN,
      requireUserVerification: true,
    });
    expect(rules(result)).toEqual([PASSKEY_USER_NOT_VERIFIED_RULE]);
    expect(result.diagnostics[0]?.severity).toBe('error');
  });

  it('flags a high-S signature that the secp256r1 host function would reject', () => {
    const result = verifyPasskeyAssertion(assertion(fixture, {}, 'high'), { domain: DOMAIN });
    expect(rules(result)).toEqual([PASSKEY_HIGH_S_RULE]);
    expect(result.signature?.lowS).toBe(false);
    // ECDSA still verifies a high-S signature; only Soroban's normalisation rule rejects it.
    expect(result.cryptographicallyValid).toBe(true);
    const s = BigInt(`0x${result.signature?.s}`);
    expect(result.signature?.compact.slice(64)).toBe(
      (P256_ORDER - s).toString(16).padStart(64, '0'),
    );
  });

  it('treats s exactly equal to n/2 as low and n/2 + 1 as high', () => {
    const verifier = new SorobanPasskeyVerifier({ domain: DOMAIN });
    const r = bigintToBytes(1n);
    const half = verifier.inspectSignature(Buffer.concat([r, bigintToBytes(P256_HALF_ORDER)]));
    const over = verifier.inspectSignature(Buffer.concat([r, bigintToBytes(P256_HALF_ORDER + 1n)]));
    expect(half.lowS).toBe(true);
    expect(over.lowS).toBe(false);
  });

  it('accepts ASN.1 DER signatures but warns that Soroban needs the 64-byte form', () => {
    const input = assertion(fixture);
    const raw = decodeBinary(input.signature);
    input.signature = b64url(encodeDerSignature(raw));
    const result = verifyPasskeyAssertion(input, { domain: DOMAIN });
    expect(rules(result)).toEqual([PASSKEY_DER_SIGNATURE_RULE]);
    expect(result.diagnostics[0]?.severity).toBe('warning');
    expect(result.valid).toBe(true);
    expect(result.signature?.format).toBe('der');
    expect(result.signature?.compact).toBe(raw.toString('hex'));
  });

  it('flags a challenge that is not the Soroban signature payload', () => {
    const client = clientData({ challenge: b64url(sha256('a different auth entry')) });
    const result = verifyPasskeyAssertion(assertion(fixture, { client }), { domain: DOMAIN });
    expect(rules(result)).toEqual([PASSKEY_CHALLENGE_MISMATCH_RULE]);
  });

  it('warns when no signature payload is supplied to check the challenge against', () => {
    const input = assertion(fixture);
    delete input.signaturePayload;
    const result = verifyPasskeyAssertion(input, { domain: DOMAIN });
    expect(rules(result)).toEqual([PASSKEY_CHALLENGE_UNBOUND_RULE]);
    expect(result.valid).toBe(true);
  });

  it('flags a clientDataJSON type other than webauthn.get', () => {
    const client = clientData({ type: 'webauthn.create' });
    const result = verifyPasskeyAssertion(assertion(fixture, { client }), { domain: DOMAIN });
    expect(rules(result)).toEqual([PASSKEY_CLIENT_TYPE_RULE]);
  });

  it('flags a clientDataJSON with no origin binding', () => {
    const client = clientData({ origin: undefined });
    const result = verifyPasskeyAssertion(assertion(fixture, { client }), { domain: DOMAIN });
    expect(rules(result)).toEqual([PASSKEY_ORIGIN_MISSING_RULE]);
  });

  it('flags an origin outside the relying-party domain', () => {
    for (const origin of [
      'https://wallet.example.com.evil.net',
      'http://wallet.example.com',
      'nonsense',
    ]) {
      const client = clientData({ origin });
      const result = verifyPasskeyAssertion(assertion(fixture, { client }), { domain: DOMAIN });
      expect(rules(result)).toEqual([PASSKEY_ORIGIN_MISMATCH_RULE]);
    }
  });

  it('accepts a subdomain origin and honours an explicit expected origin', () => {
    const client = clientData({ origin: 'https://app.wallet.example.com' });
    expect(verifyPasskeyAssertion(assertion(fixture, { client }), { domain: DOMAIN }).valid).toBe(
      true,
    );
    const pinned = verifyPasskeyAssertion(assertion(fixture, { client }), {
      domain: DOMAIN,
      expectedOrigin: ORIGIN,
    });
    expect(rules(pinned)).toEqual([PASSKEY_ORIGIN_MISMATCH_RULE]);
  });

  it('flags a signature made by a different key', () => {
    const input = assertion(fixture);
    input.publicKey = keypair().publicKey.toString('base64url');
    const result = verifyPasskeyAssertion(input, { domain: DOMAIN });
    expect(rules(result)).toEqual([PASSKEY_SIGNATURE_INVALID_RULE]);
    expect(result.cryptographicallyValid).toBe(false);
  });

  it('flags a tampered authenticatorData counter as an invalid signature', () => {
    const input = assertion(fixture);
    const data = authData({ signCount: 8 });
    input.authenticatorData = b64url(data);
    expect(rules(verifyPasskeyAssertion(input, { domain: DOMAIN }))).toEqual([
      PASSKEY_SIGNATURE_INVALID_RULE,
    ]);
  });

  it('reports malformed inputs without throwing', () => {
    const good = assertion(fixture);
    const cases: [Partial<PasskeyAssertion>, string][] = [
      [{ authenticatorData: b64url(Buffer.alloc(36)) }, 'authenticatorData'],
      [{ clientDataJSON: b64url(Buffer.from('{not json')) }, 'clientDataJSON'],
      [{ clientDataJSON: b64url(Buffer.from('[1]')) }, 'clientDataJSON'],
      [{ signature: b64url(Buffer.alloc(63)) }, 'signature'],
      [{ signature: b64url(Buffer.alloc(64)) }, 'signature'],
      [
        { signature: b64url(Buffer.concat([bigintToBytes(1n), bigintToBytes(P256_ORDER)])) },
        'signature',
      ],
      [{ publicKey: Buffer.alloc(65, 0x02).toString('hex') }, 'publicKey'],
      [
        { publicKey: Buffer.concat([Buffer.from([4]), Buffer.alloc(64, 0xff)]).toString('hex') },
        'publicKey',
      ],
      [{ signaturePayload: 'abcd' }, 'signaturePayload'],
    ];
    for (const [override, field] of cases) {
      const result = verifyPasskeyAssertion({ ...good, ...override }, { domain: DOMAIN });
      expect(result.valid, field).toBe(false);
      expect(
        result.diagnostics.some((d) => d.rule === PASSKEY_MALFORMED_RULE && d.path === field),
        field,
      ).toBe(true);
    }
  });

  it('reports a missing field as malformed', () => {
    const input = assertion(fixture) as Partial<PasskeyAssertion>;
    delete input.publicKey;
    const result = verifyPasskeyAssertion(input as PasskeyAssertion, { domain: DOMAIN });
    expect(rules(result)).toContain(PASSKEY_MALFORMED_RULE);
    expect(result.cryptographicallyValid).toBeUndefined();
  });

  it('reports every missing field without attempting verification', () => {
    const result = verifyPasskeyAssertion({} as PasskeyAssertion, { domain: DOMAIN });
    expect(result.diagnostics.map((d) => d.path)).toEqual([
      'authenticatorData',
      'clientDataJSON',
      'signature',
      'publicKey',
    ]);
    expect(result.cryptographicallyValid).toBeUndefined();
  });

  it('rejects an empty relying-party domain', () => {
    expect(() => new SorobanPasskeyVerifier({ domain: ' ' })).toThrow(/domain/);
  });
});

describe('binary helpers', () => {
  it('decodes hex, 0x-hex, base64 and base64url input', () => {
    expect(decodeBinary('0x0aff')).toEqual(Buffer.from([0x0a, 0xff]));
    expect(decodeBinary('0AFF')).toEqual(Buffer.from([0x0a, 0xff]));
    expect(decodeBinary('-_8')).toEqual(Buffer.from([0xfb, 0xff]));
    expect(decodeBinary('+/8=')).toEqual(Buffer.from([0xfb, 0xff]));
    expect(() => decodeBinary('not base64!')).toThrow();
  });

  it('parses the authenticatorData flag bits from WebAuthn section 6.1', () => {
    const parsed = parseAuthenticatorData(authData({ flags: 0xdd, signCount: 0x01020304 }));
    expect(parsed.flags).toEqual({
      userPresent: true,
      userVerified: true,
      backupEligible: true,
      backupState: true,
      attestedCredentialData: true,
      extensionData: true,
    });
    expect(parsed.signCount).toBe(0x01020304);
    expect(parsed.rpIdHash).toBe(sha256(DOMAIN).toString('hex'));
  });

  it('round-trips DER and rejects non-canonical encodings', () => {
    const raw = Buffer.concat([bigintToBytes(0x80n), bigintToBytes(0x7fn)]);
    const der = encodeDerSignature(raw);
    expect(der.toString('hex')).toBe('3007020200800201' + '7f');
    expect(parseDerSignature(der)).toEqual({ r: 0x80n, s: 0x7fn });
    const bad = [
      '3107020200800201' + '7f', // not a SEQUENCE
      '3008020200800201' + '7f', // length mismatch
      '3007030200800201' + '7f', // r is not an INTEGER
      '30070202000102017f', // non-minimal r (leading zero before a low byte)
      '3006020180' + '02017f', // negative r
      '30050200' + '02017f', // zero-length r
      '30080202008002017f00', // trailing bytes inside the SEQUENCE
      '308107020200800201' + '7f', // long-form length
    ];
    for (const hex of bad) expect(() => parseDerSignature(Buffer.from(hex, 'hex')), hex).toThrow();
  });
});

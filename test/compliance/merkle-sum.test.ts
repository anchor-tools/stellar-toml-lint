import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import {
  MAX_LIABILITY_SUM,
  MerkleSumLiabilityEngine,
  horizonSupplyStroops,
} from '../../src/compliance/merkleSumEngine.js';
import type {
  LiabilityReceipt,
  LiabilityVerificationOptions,
} from '../../src/compliance/merkleSumEngine.js';

const keys = generateKeyPairSync('ed25519'),
  other = generateKeyPairSync('ed25519');
const privatePem = keys.privateKey.export({ format: 'pem', type: 'pkcs8' }).toString();
const publicPem = keys.publicKey.export({ format: 'pem', type: 'spki' }).toString();
const engine = new MerkleSumLiabilityEngine();
const leaves = (n = 3) =>
  Array.from({ length: n }, (_, i) => ({
    accountHash: i.toString(16).padStart(64, '0'),
    assetCode: 'USD',
    balanceStroops: String(i + 1),
    salt: (i + 5).toString(16).padStart(64, '0'),
  }));
const options = (): LiabilityVerificationOptions => ({
  trustedPublicKey: publicPem,
  reserves: [{ source: 'bank', assetCode: 'USD', totalStroops: '1000' }],
});
const built = () => engine.build(leaves(), keys.privateKey);
const clone = (receipt: LiabilityReceipt) => structuredClone(receipt);

describe('MerkleSumLiabilityEngine', () => {
  it('compares Horizon decimal supply exactly without floating-point rounding', () => {
    expect(horizonSupplyStroops('9007199254740993.0000001')).toBe('90071992547409930000001');
    expect(horizonSupplyStroops('0')).toBe('0');
    expect(horizonSupplyStroops('1.1')).toBe('11000000');
    for (const value of ['-1', '+1', '01', '1.00000001', '1e2', '', 1, '9'.repeat(40)])
      expect(() => horizonSupplyStroops(value)).toThrow();
    expect(
      engine.verify(built().receipts[0], {
        trustedPublicKey: keys.publicKey,
        reserves: [{ source: 'horizon', assetCode: 'USD', amount: '0.0000006' }],
      }).ok,
    ).toBe(true);
    expect(
      engine.verify(built().receipts[0], {
        trustedPublicKey: keys.publicKey,
        reserves: [{ source: 'horizon', assetCode: 'USD', amount: '0.0000005' }],
      }).ok,
    ).toBe(false);
    for (const reserve of [
      { source: 'bank', assetCode: 'USD', amount: '1' },
      { source: 'horizon', assetCode: 'USD', amount: '1', totalStroops: '1' },
    ])
      expect(
        engine.verify(built().receipts[0], { ...options(), reserves: [reserve as any] }).ok,
      ).toBe(false);
  });
  it.each([1, 2, 3, 4, 5, 9])('round-trips all %s receipts, including odd promotions', (count) => {
    const bundle = engine.build(leaves(count), privatePem);
    expect(bundle.root.sum).toBe(String((count * (count + 1)) / 2));
    for (const receipt of bundle.receipts)
      expect(engine.verify(JSON.parse(JSON.stringify(receipt)), options())).toEqual({
        ok: true,
        errors: [],
        liabilitySum: bundle.root.sum,
        assetCode: 'USD',
      });
  });
  it('matches an independently constructed domain-separated two-leaf root', () => {
    const input = leaves(2);
    const sum = (n: number) => Buffer.from(n.toString(16).padStart(32, '0'), 'hex');
    const hash = (bytes: Buffer) => createHash('sha256').update(bytes).digest();
    const nodes = input.map((item) =>
      hash(
        Buffer.concat([
          Buffer.from([0]),
          Buffer.from(item.accountHash, 'hex'),
          Buffer.from([3]),
          Buffer.from('USD'),
          sum(Number(item.balanceStroops)),
          Buffer.from(item.salt, 'hex'),
        ]),
      ),
    );
    const expected = hash(
      Buffer.concat([Buffer.from([1]), nodes[0]!, sum(1), nodes[1]!, sum(2)]),
    ).toString('hex');
    expect(engine.build(input, keys.privateKey).root.hash).toBe(expected);
  });
  it('generates random salts and supports zero and exact uint128 balances', () => {
    const input: any = leaves(1);
    delete input[0].salt;
    const a = engine.build(input, keys.privateKey),
      b = engine.build(input, keys.privateKey);
    expect(a.receipts[0]!.leaf.salt).toMatch(/^[a-f0-9]{64}$/);
    expect(a.root.hash).not.toBe(b.root.hash);
    for (const balance of ['0', MAX_LIABILITY_SUM.toString()]) {
      const leaf = { ...leaves(1)[0]!, balanceStroops: balance };
      const receipt = engine.build([leaf], keys.privateKey).receipts[0]!;
      expect(
        engine.verify(receipt, {
          trustedPublicKey: keys.publicKey,
          reserves: [
            { source: 'horizon', assetCode: 'USD', totalStroops: MAX_LIABILITY_SUM.toString() },
          ],
        }).ok,
      ).toBe(true);
    }
  });
  it.each([null, {}, [], new Array(1_000_001)])('rejects invalid leaf collections', (input) => {
    expect(() => engine.build(input, keys.privateKey)).toThrow();
  });
  it('rejects wrong signing keys and duplicate/mixed assets', () => {
    const ec = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
    expect(() => engine.build(leaves(), ec.privateKey)).toThrow('Ed25519');
    expect(() => engine.build(leaves(), keys.publicKey)).toThrow('private');
    expect(() => engine.build([leaves(1)[0], leaves(1)[0]], keys.privateKey)).toThrow('Duplicate');
    expect(() =>
      engine.build([leaves(2)[0], { ...leaves(2)[1], assetCode: 'EUR' }], keys.privateKey),
    ).toThrow('one asset');
  });
  it.each([
    '-1',
    '+1',
    '01',
    '1.0',
    '1e2',
    '',
    ' ',
    '9'.repeat(40),
    (MAX_LIABILITY_SUM + 1n).toString(),
    1,
    null,
  ])('rejects malformed or overflowing balance %s', (balanceStroops) => {
    expect(() => engine.build([{ ...leaves(1)[0], balanceStroops }], keys.privateKey)).toThrow();
  });
  it.each([
    [null],
    [{ ...leaves(1)[0], accountHash: 'bad' }],
    [{ ...leaves(1)[0], salt: 'A'.repeat(64) }],
    [{ ...leaves(1)[0], assetCode: 'TOO_LONG_ASSET' }],
    [{ ...leaves(1)[0], assetCode: '' }],
  ])('rejects malformed leaf fields', (...input) => {
    expect(() => engine.build(input, keys.privateKey)).toThrow();
  });
  it('rejects parent overflow instead of wrapping', () => {
    const input = leaves(2);
    input[0]!.balanceStroops = MAX_LIABILITY_SUM.toString();
    expect(() => engine.build(input, keys.privateKey)).toThrow('uint128');
  });
  it.each([
    [
      'leaf-balance',
      (r: any) => {
        r.leaf.balanceStroops = '10';
      },
    ],
    [
      'negative-leaf',
      (r: any) => {
        r.leaf.balanceStroops = '-1';
      },
    ],
    [
      'leaf-salt',
      (r: any) => {
        r.leaf.salt = 'f'.repeat(64);
      },
    ],
    [
      'account',
      (r: any) => {
        r.leaf.accountHash = 'f'.repeat(64);
      },
    ],
    [
      'asset',
      (r: any) => {
        r.leaf.assetCode = 'EUR';
      },
    ],
    [
      'root-scheme',
      (r: any) => {
        r.root.scheme = 'other';
      },
    ],
    [
      'root-hash',
      (r: any) => {
        r.root.hash = 'x'.repeat(64);
      },
    ],
    [
      'root-sum',
      (r: any) => {
        r.root.sum = '-1';
      },
    ],
    [
      'signed-root',
      (r: any) => {
        r.root.sum = '7';
      },
    ],
    [
      'signer',
      (r: any) => {
        r.root.publicKey = other.publicKey.export({ type: 'spki', format: 'pem' }).toString();
      },
    ],
    [
      'bad-signature',
      (r: any) => {
        r.root.signature = 'x';
      },
    ],
    [
      'forged-signature',
      (r: any) => {
        r.root.signature = Buffer.alloc(64).toString('base64');
      },
    ],
    [
      'count-type',
      (r: any) => {
        r.root.leafCount = '3';
      },
    ],
    [
      'count-zero',
      (r: any) => {
        r.root.leafCount = 0;
      },
    ],
    [
      'count-fraction',
      (r: any) => {
        r.root.leafCount = 1.5;
      },
    ],
    [
      'count-huge',
      (r: any) => {
        r.root.leafCount = 1_000_001;
      },
    ],
    [
      'index-type',
      (r: any) => {
        r.leafIndex = '0';
      },
    ],
    [
      'index-negative',
      (r: any) => {
        r.leafIndex = -1;
      },
    ],
    [
      'index-fraction',
      (r: any) => {
        r.leafIndex = 0.5;
      },
    ],
    [
      'index-range',
      (r: any) => {
        r.leafIndex = 3;
      },
    ],
    [
      'path-type',
      (r: any) => {
        r.path = null;
      },
    ],
    [
      'path-long',
      (r: any) => {
        r.path = new Array(21);
      },
    ],
    [
      'path-missing',
      (r: any) => {
        r.path = [];
      },
    ],
    [
      'path-extra',
      (r: any) => {
        r.path.push(r.path[0]);
      },
    ],
    [
      'path-side',
      (r: any) => {
        r.path[0].side = 'left';
      },
    ],
    [
      'sibling-hash',
      (r: any) => {
        r.path[0].hash = 'b'.repeat(64);
      },
    ],
    [
      'sibling-sum',
      (r: any) => {
        r.path[0].sum = '4';
      },
    ],
    [
      'negative-sibling',
      (r: any) => {
        r.path[0].sum = '-1';
      },
    ],
    [
      'overflow-sibling',
      (r: any) => {
        r.path[0].sum = MAX_LIABILITY_SUM.toString();
      },
    ],
  ])('rejects %s tampering', (_, mutate) => {
    const receipt = clone(built().receipts[0]!);
    mutate(receipt);
    expect(engine.verify(receipt, options()).ok).toBe(false);
  });
  it('rejects malformed objects and never trusts a self-signed substituted root', () => {
    expect(engine.verify(null, options()).ok).toBe(false);
    const attack = engine.build(leaves(), other.privateKey).receipts[0]!;
    expect(engine.verify(attack, options()).errors[0]).toContain('not trusted');
    const ec = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
    expect(
      engine.verify(built().receipts[0], { ...options(), trustedPublicKey: ec.publicKey }).ok,
    ).toBe(false);
    expect(
      engine.verify(built().receipts[0], { ...options(), trustedPublicKey: keys.privateKey }).ok,
    ).toBe(false);
  });
  it.each(
    [
      [],
      null,
      [{ source: 'other', assetCode: 'USD', totalStroops: '100' }],
      [{ source: 'bank', assetCode: 'EUR', totalStroops: '100' }],
      [{ source: 'bank', assetCode: 'USD', totalStroops: '5' }],
      [{ source: 'horizon', assetCode: 'USD', totalStroops: '-1' }],
    ].map((reserves) => [reserves]),
  )('requires sufficient matching independent reserves', (reserves) => {
    expect(engine.verify(built().receipts[0], { ...options(), reserves: reserves as any }).ok).toBe(
      false,
    );
  });
  it('requires BOTH hash and sum to reconstruct even when a root is legitimately signed', () => {
    const r = clone(built().receipts[0]!);
    r.root.sum = '7';
    r.root.signature = sign(
      null,
      Buffer.from(
        JSON.stringify([
          r.root.scheme,
          r.root.assetCode,
          r.root.leafCount,
          r.root.hash,
          r.root.sum,
        ]),
      ),
      keys.privateKey,
    ).toString('base64');
    expect(engine.verify(r, options()).ok).toBe(false);
  });
  it('rejects alternate non-canonical base64 encodings of the same signature bytes', () => {
    const r = clone(built().receipts[0]!);
    const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
    const last = alphabet.indexOf(r.root.signature[85]!);
    r.root.signature = r.root.signature.slice(0, 85) + alphabet[last + 1] + '==';
    expect(engine.verify(r, options()).errors[0]).toContain('Non-canonical');
  });
});

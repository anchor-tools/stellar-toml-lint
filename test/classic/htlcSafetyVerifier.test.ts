import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { createHash } from 'node:crypto';
import {
  Account,
  Asset,
  Keypair,
  Networks,
  Operation,
  StrKey,
  TransactionBuilder,
} from '@stellar/stellar-base';
import {
  DEFAULT_MIN_SAFETY_MARGIN_SECONDS,
  HtlcSafetyVerifier,
  checkPreimage,
  decodeHashLockSigner,
  encodeHashLockSigner,
  renderHtlcReport,
  sha256Preimage,
  verifyHtlc,
  type HtlcAccountSnapshot,
} from '../../src/classic/htlcSafetyVerifier.js';

const kp = (n: number) => Keypair.fromRawEd25519Seed(Buffer.alloc(32, n));
const ESCROW = kp(1).publicKey();
const REFUND_SIGNER = kp(2).publicKey();
const OTHER = kp(3).publicKey();
const PASS = Networks.TESTNET;
const NOW = 1_700_000_000;
const PREIMAGE = Buffer.alloc(32, 7);
const HASH = createHash('sha256').update(PREIMAGE).digest();
const HASH_SIGNER = StrKey.encodeSha256Hash(HASH);

function envelope(maxTime: number, source = ESCROW): string {
  return new TransactionBuilder(new Account(source, '99'), {
    fee: '100',
    networkPassphrase: PASS,
    timebounds: { minTime: '0', maxTime: String(maxTime) },
  })
    .addOperation(Operation.payment({ destination: OTHER, asset: Asset.native(), amount: '1' }))
    .build()
    .toXDR();
}

const ACCOUNT: HtlcAccountSnapshot = {
  account_id: ESCROW,
  master_weight: 0,
  thresholds: { low_threshold: 1, med_threshold: 2, high_threshold: 2 },
  signers: [
    { key: ESCROW, weight: 0, type: 'ed25519_public_key' },
    { key: HASH_SIGNER, weight: 2, type: 'sha256_hash' },
    { key: REFUND_SIGNER, weight: 2, type: 'ed25519_public_key' },
  ],
};

const baseInput = () => ({
  claimXdr: envelope(NOW + 3600),
  refundXdr: envelope(NOW + 3600 + 7200),
  preimage: PREIMAGE,
  account: ACCOUNT,
  refundSignerKeys: [REFUND_SIGNER],
  networkPassphrase: PASS,
  now: NOW,
});

describe('hash-lock signer and preimage', () => {
  it('encodes and decodes X... keys', () => {
    const key = encodeHashLockSigner(HASH);
    expect(key).toBe(HASH_SIGNER);
    expect(decodeHashLockSigner(key)).toEqual(HASH);
    expect(() => decodeHashLockSigner('GABC')).toThrow(/X/);
    expect(() => decodeHashLockSigner('Xinvalid')).toThrow(/Invalid X/);
  });

  it('hashes preimages with SHA-256', () => {
    expect(sha256Preimage(PREIMAGE)).toEqual(HASH);
    expect(sha256Preimage('hello').toString('hex')).toBe(
      '2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824',
    );
  });

  it('rejects short preimages and mismatches', () => {
    const short = checkPreimage('too short', HASH_SIGNER);
    expect(short.bytes).toBeLessThan(32);
    expect(short.findings.map((f) => f.id)).toContain('short-preimage');
    expect(short.matches).toBe(false);

    const good = checkPreimage(PREIMAGE, HASH_SIGNER);
    expect(good.matches).toBe(true);
    expect(good.findings).toEqual([]);

    const wrong = checkPreimage(Buffer.alloc(32, 9), HASH_SIGNER);
    expect(wrong.matches).toBe(false);
    expect(wrong.findings.map((f) => f.id)).toContain('preimage-mismatch');
  });
});

describe('HTLC timeout ordering', () => {
  it('accepts a valid Stellar-to-BTC swap', () => {
    const report = verifyHtlc(baseInput());
    expect(report.ok).toBe(true);
    expect(report.timeoutMarginSeconds).toBe(7200);
    expect(report.findings.filter((f) => f.severity === 'error')).toEqual([]);
    expect(report.hashSignerKey).toBe(HASH_SIGNER);
    expect(report.preimageBytes).toBe(32);
  });

  it('accepts a Stellar-to-EVM swap with an explicit responder refund envelope', () => {
    const report = verifyHtlc({
      ...baseInput(),
      responderRefundXdr: envelope(NOW + 1000),
      refundXdr: envelope(NOW + 1000 + 3600),
    });
    expect(report.ok).toBe(true);
    expect(report.timeoutMarginSeconds).toBe(3600);
    expect(report.refundResponder?.maxTime).toBe(String(NOW + 1000));
  });

  it('flags overlapping timelocks', () => {
    const report = verifyHtlc({
      ...baseInput(),
      refundXdr: envelope(NOW + 1800),
    });
    expect(report.ok).toBe(false);
    expect(report.findings.map((f) => f.id)).toContain('overlapping-timelocks');
  });

  it('flags a timeout margin below one hour', () => {
    const report = verifyHtlc({
      ...baseInput(),
      refundXdr: envelope(NOW + 3600 + 1800),
    });
    expect(report.ok).toBe(false);
    expect(report.findings.map((f) => f.id)).toContain('unsafe-timeout-margin');
    expect(DEFAULT_MIN_SAFETY_MARGIN_SECONDS).toBe(3600);
  });

  it('flags missing timebounds and expired timelocks', () => {
    const noBounds = new TransactionBuilder(new Account(ESCROW, '99'), {
      fee: '100',
      networkPassphrase: PASS,
    })
      .addOperation(Operation.payment({ destination: OTHER, asset: Asset.native(), amount: '1' }))
      .setTimeout(0)
      .build()
      .toXDR();
    const missing = verifyHtlc({ ...baseInput(), claimXdr: noBounds });
    expect(missing.ok).toBe(false);
    expect(missing.findings.map((f) => f.id)).toContain('missing-timeout');
    expect(missing.timeoutMarginSeconds).toBeNull();

    const expired = verifyHtlc({
      ...baseInput(),
      claimXdr: envelope(NOW - 10),
      refundXdr: envelope(NOW + 7200),
    });
    expect(expired.findings.map((f) => f.id)).toContain('expired-timelock');
  });

  it('throws on unreadable XDR', () => {
    expect(() => verifyHtlc({ ...baseInput(), claimXdr: 'not-xdr' })).toThrow(
      /Cannot decode HTLC transaction XDR/,
    );
  });
});

describe('HTLC account lock', () => {
  it('flags an unlocked master key', () => {
    const report = verifyHtlc({
      ...baseInput(),
      account: { ...ACCOUNT, master_weight: 1 },
    });
    expect(report.ok).toBe(false);
    expect(report.findings.map((f) => f.id)).toContain('master-weight-unlocked');
  });

  it('flags a missing X... signer or unreachable claim threshold', () => {
    const missing = verifyHtlc({
      ...baseInput(),
      account: {
        ...ACCOUNT,
        signers: [
          { key: ESCROW, weight: 0 },
          { key: REFUND_SIGNER, weight: 2 },
        ],
      },
      preimage: undefined,
    });
    expect(missing.findings.map((f) => f.id)).toContain('missing-hash-signer');

    const low = verifyHtlc({
      ...baseInput(),
      account: {
        ...ACCOUNT,
        signers: [
          { key: ESCROW, weight: 0 },
          { key: HASH_SIGNER, weight: 1, type: 'sha256_hash' },
          { key: REFUND_SIGNER, weight: 2 },
        ],
      },
    });
    expect(low.findings.map((f) => f.id)).toContain('claim-threshold-unreachable');
  });

  it('flags unreachable refund thresholds and missing refund signers', () => {
    const noRefund = verifyHtlc({
      ...baseInput(),
      account: {
        ...ACCOUNT,
        signers: [
          { key: ESCROW, weight: 0 },
          { key: HASH_SIGNER, weight: 2, type: 'sha256_hash' },
        ],
      },
      refundSignerKeys: [],
    });
    expect(noRefund.findings.map((f) => f.id)).toContain('missing-refund-signer');

    const weak = verifyHtlc({
      ...baseInput(),
      account: {
        ...ACCOUNT,
        signers: [
          { key: ESCROW, weight: 0 },
          { key: HASH_SIGNER, weight: 2, type: 'sha256_hash' },
          { key: REFUND_SIGNER, weight: 1 },
        ],
      },
    });
    expect(weak.findings.map((f) => f.id)).toContain('refund-threshold-unreachable');
  });

  it('flags a signer that can extract funds alone', () => {
    const report = verifyHtlc({
      ...baseInput(),
      account: {
        ...ACCOUNT,
        signers: [
          { key: ESCROW, weight: 0 },
          { key: HASH_SIGNER, weight: 2, type: 'sha256_hash' },
          { key: REFUND_SIGNER, weight: 2 },
          { key: OTHER, weight: 2 },
        ],
      },
    });
    expect(report.findings.map((f) => f.id)).toContain('unilateral-signer');
  });

  it('flags zero thresholds and invalid signer keys', () => {
    const report = verifyHtlc({
      ...baseInput(),
      hashSignerKey: 'Xbad',
      account: { ...ACCOUNT, thresholds: { med_threshold: 0 } },
    });
    expect(report.findings.map((f) => f.id)).toContain('invalid-hash-signer');
    expect(report.findings.map((f) => f.id)).toContain('zero-threshold');
  });
});

describe('HTLC rendering', () => {
  it('renders text reports and JSON structures', () => {
    const report = new HtlcSafetyVerifier({ networkPassphrase: PASS }).verify(baseInput());
    const text = renderHtlcReport(report);
    expect(text).toContain('HTLC safety verification:');
    expect(text).toContain('Result: HTLC is safe.');
    expect(JSON.parse(JSON.stringify(report)).ok).toBe(true);
  });
});

const run = promisify(execFile);
const here = dirname(fileURLToPath(import.meta.url));
const CLI = join(here, '..', '..', 'dist', 'cli.js');
let dir: string;

async function cli(args: string[]): Promise<{ code: number; stdout: string; stderr: string }> {
  try {
    const { stdout, stderr } = await run('node', [CLI, ...args], {
      env: { ...process.env, NO_COLOR: '1' },
      cwd: dir,
      maxBuffer: 8 * 1024 * 1024,
    });
    return { code: 0, stdout, stderr };
  } catch (error) {
    const e = error as { code?: number; stdout?: string; stderr?: string };
    return { code: e.code ?? 1, stdout: e.stdout ?? '', stderr: e.stderr ?? '' };
  }
}

beforeAll(async () => {
  dir = await mkdtemp(join(tmpdir(), 'htlc-cli-'));
  await writeFile(join(dir, 'claim.xdr'), envelope(NOW + 3600));
  await writeFile(join(dir, 'refund.xdr'), envelope(NOW + 3600 + 7200));
  await writeFile(join(dir, 'account.json'), JSON.stringify(ACCOUNT));
});

afterAll(async () => {
  await rm(dir, { recursive: true, force: true });
});

describe('verify-htlc CLI', () => {
  it('exits 0 for a safe HTLC and prints JSON with --json', async () => {
    const args = [
      'verify-htlc',
      '--claim-file',
      'claim.xdr',
      '--refund-file',
      'refund.xdr',
      '--network',
      'testnet',
      '--preimage-hex',
      PREIMAGE.toString('hex'),
      '--account-snapshot',
      'account.json',
      '--refund-signer',
      REFUND_SIGNER,
      '--now',
      String(NOW),
    ];
    const text = await cli(args);
    expect(text.code).toBe(0);
    expect(text.stdout).toContain('Result: HTLC is safe.');

    const json = await cli([...args, '--json']);
    expect(json.code).toBe(0);
    expect(JSON.parse(json.stdout).ok).toBe(true);
  });

  it('exits 1 for an unsafe HTLC', async () => {
    await writeFile(join(dir, 'unsafe.xdr'), envelope(NOW + 1800));
    const result = await cli([
      'verify-htlc',
      '--claim-file',
      'claim.xdr',
      '--refund-file',
      'unsafe.xdr',
      '--network',
      'testnet',
      '--now',
      String(NOW),
    ]);
    expect(result.code).toBe(1);
    expect(result.stdout).toContain('UNSAFE');
  });

  it('exits 2 for usage errors', async () => {
    expect((await cli(['verify-htlc'])).code).toBe(2);
    expect(
      (
        await cli([
          'verify-htlc',
          '--claim-file',
          'claim.xdr',
          '--refund-file',
          'refund.xdr',
          '--unknown',
        ])
      ).code,
    ).toBe(2);
    expect(
      (await cli(['verify-htlc', '--claim-file', 'missing.xdr', '--refund-file', 'refund.xdr']))
        .code,
    ).toBe(2);
    expect(
      (
        await cli([
          'verify-htlc',
          '--claim-file',
          'claim.xdr',
          '--refund-file',
          'refund.xdr',
          '--preimage-hex',
          'zz',
        ])
      ).code,
    ).toBe(2);
  });

  it('is described in --help', async () => {
    const { stdout } = await cli(['--help']);
    expect(stdout).toContain('verify-htlc');
    expect(stdout).toContain('verify-sep5');
    expect(stdout).toContain('verify-sep40');
  });
});

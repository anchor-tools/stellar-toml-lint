import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';
import { mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import {
  Account,
  Asset,
  Keypair,
  Networks,
  Operation,
  TransactionBuilder,
} from '@stellar/stellar-base';
import {
  PreAuthTxAuditor,
  auditPreAuthTxSigners,
  classifyPreAuthEnvelope,
  fetchAccountForPreAuthAudit,
  parsePreAuthAccountSnapshot,
  preAuthTxHash,
  preAuthTxKeyForTransaction,
  renderPreAuthReport,
} from '../../src/classic/preAuthTxAuditor.js';

const kp = (n: number) => Keypair.fromRawEd25519Seed(Buffer.alloc(32, n));
const ACCOUNT = kp(1).publicKey();
const DEST = kp(2).publicKey();
const PASS = Networks.TESTNET;
const NOW = 1_700_000_000;

interface EnvelopeOptions {
  source?: string;
  minSequence?: string;
  maxTime?: string;
  minTime?: string;
}

function envelope(sequence: bigint, options: EnvelopeOptions = {}): string {
  const source = options.source ?? ACCOUNT;
  const builder = new TransactionBuilder(new Account(source, (sequence - 1n).toString()), {
    fee: '100',
    networkPassphrase: PASS,
    ...(options.maxTime !== undefined || options.minTime !== undefined
      ? {
          timebounds: {
            minTime: options.minTime ?? '0',
            maxTime: options.maxTime ?? '0',
          },
        }
      : {}),
    ...(options.minSequence !== undefined ? { minAccountSequence: options.minSequence } : {}),
  });
  builder.addOperation(
    Operation.payment({ destination: DEST, asset: Asset.native(), amount: '1' }),
  );
  if (options.maxTime === undefined && options.minTime === undefined) builder.setTimeout(0);
  return builder.build().toXDR();
}

function account(sequence: string, signers: { key: string; weight: number; type?: string }[]) {
  return { account_id: ACCOUNT, sequence, signers };
}

const sn = (xdr: string, pass = PASS) => preAuthTxKeyForTransaction(xdr, pass);

describe('PreAuthTx key and envelope handling', () => {
  it('derives a T... key from a transaction hash', () => {
    const key = sn(envelope(101n));
    expect(key.startsWith('T')).toBe(true);
    expect(preAuthTxHash(key)).toHaveLength(64);
    expect(preAuthTxHash('Tnot-a-key')).toBeUndefined();
  });
});

describe('PreAuthTx signer lifecycle', () => {
  it('marks an executable transaction valid', () => {
    const xdr = envelope(101n, { maxTime: String(NOW + 3600) });
    const report = auditPreAuthTxSigners({
      account: account('100', [{ key: sn(xdr), weight: 1, type: 'preauth_tx' }]),
      envelopes: [{ id: 'tx1', xdr }],
      networkPassphrase: PASS,
      now: NOW,
    });
    expect(report.signers[0]?.status).toBe('valid');
    expect(report.signers[0]?.dead).toBe(false);
    expect(report.dead).toBe(0);
    expect(report.lockedReserveXlm).toBe(0);
    expect(report.ok).toBe(true);
  });

  it('accepts a queued future sequence and a minSeqNum precondition', () => {
    const queued = envelope(105n, { maxTime: String(NOW + 3600) });
    const queuedReport = auditPreAuthTxSigners({
      account: account('100', [{ key: sn(queued), weight: 1 }]),
      envelopes: [{ id: 'q', xdr: queued }],
      networkPassphrase: PASS,
      now: NOW,
    });
    expect(queuedReport.signers[0]?.status).toBe('queued');
    expect(queuedReport.signers[0]?.dead).toBe(false);

    const precond = envelope(200n, {
      minSequence: '100',
      maxTime: String(NOW + 3600),
    });
    const precondReport = auditPreAuthTxSigners({
      account: account('100', [{ key: sn(precond), weight: 1 }]),
      envelopes: [{ id: 'p', xdr: precond }],
      networkPassphrase: PASS,
      now: NOW,
    });
    expect(precondReport.signers[0]?.status).toBe('valid');
  });

  it('flags a sequence-invalidated signer and recommends SetOptions cleanup', () => {
    const xdr = envelope(100n, { maxTime: String(NOW + 3600) });
    const key = sn(xdr);
    const report = auditPreAuthTxSigners({
      account: account('100', [{ key, weight: 1 }]),
      envelopes: [{ id: 'old', xdr }],
      networkPassphrase: PASS,
      now: NOW,
    });
    expect(report.signers[0]?.status).toBe('invalidated');
    expect(report.signers[0]?.dead).toBe(true);
    expect(report.ok).toBe(false);
    expect(report.lockedReserveXlm).toBe(0.5);
    expect(report.cleanup).toEqual([
      expect.objectContaining({
        operation: 'SetOptions',
        signer: { preAuthTx: key, weight: 0 },
      }),
    ]);
  });

  it('flags an expired time bound', () => {
    const xdr = envelope(101n, { maxTime: String(NOW - 1) });
    const report = auditPreAuthTxSigners({
      account: account('100', [{ key: sn(xdr), weight: 1 }]),
      envelopes: [{ id: 'expired', xdr }],
      networkPassphrase: PASS,
      now: NOW,
    });
    expect(report.signers[0]?.status).toBe('expired');
    expect(report.signers[0]?.dead).toBe(true);
  });

  it('flags a transaction that is not yet valid without marking it dead', () => {
    const xdr = envelope(101n, { minTime: String(NOW + 100), maxTime: String(NOW + 500) });
    const report = auditPreAuthTxSigners({
      account: account('100', [{ key: sn(xdr), weight: 1 }]),
      envelopes: [{ id: 'future', xdr }],
      networkPassphrase: PASS,
      now: NOW,
    });
    expect(report.signers[0]?.status).toBe('not-yet-valid');
    expect(report.signers[0]?.dead).toBe(false);
  });

  it('flags an orphaned signer with no matching envelope', () => {
    const xdr = envelope(101n);
    const key = sn(xdr);
    const report = auditPreAuthTxSigners({
      account: account('100', [{ key, weight: 1 }]),
      envelopes: [],
      networkPassphrase: PASS,
      now: NOW,
    });
    expect(report.signers[0]?.status).toBe('orphaned');
    expect(report.signers[0]?.dead).toBe(true);
    expect(report.signers[0]?.findingSeverity).toBe('warning');
    expect(report.lockedReserveXlm).toBe(0.5);
  });

  it('detects a wrong-network hash', () => {
    const xdr = envelope(101n);
    const keyForPublic = sn(xdr, Networks.PUBLIC);
    const report = auditPreAuthTxSigners({
      account: account('100', [{ key: keyForPublic, weight: 1 }]),
      envelopes: [{ id: 'mainnet-tx', xdr }],
      networkPassphrase: PASS,
      now: NOW,
    });
    expect(report.signers[0]?.status).toBe('wrong-network');
    expect(report.signers[0]?.dead).toBe(true);
    expect(report.signers[0]?.message).toMatch(/public/);
  });

  it('flags an envelope from another source account', () => {
    const xdr = envelope(101n, { source: DEST });
    const report = auditPreAuthTxSigners({
      account: account('100', [{ key: sn(xdr), weight: 1 }]),
      envelopes: [{ id: 'other', xdr }],
      networkPassphrase: PASS,
      now: NOW,
    });
    expect(report.signers[0]?.status).toBe('wrong-account');
    expect(report.signers[0]?.dead).toBe(true);
  });

  it('flags an invalid T... key and an unreadable envelope', () => {
    const report = auditPreAuthTxSigners({
      account: account('100', [{ key: 'Tbroken', weight: 1 }]),
      envelopes: [{ id: 'bad', xdr: 'not-xdr' }],
      networkPassphrase: PASS,
      now: NOW,
    });
    expect(report.signers.map((s) => s.status)).toContain('invalid-key');
    expect(report.ok).toBe(false);
    expect(report.signers.some((s) => s.message.includes('unreadable envelope'))).toBe(true);
  });

  it('counts reserve for several dead signers with a custom base reserve', () => {
    const a = envelope(90n);
    const b = envelope(91n);
    const report = new PreAuthTxAuditor({ baseReserveXlm: 1 }).audit({
      account: account('100', [
        { key: sn(a), weight: 1 },
        { key: sn(b), weight: 1 },
        { key: ACCOUNT, weight: 1 },
      ]),
      envelopes: [{ xdr: a }, { xdr: b }],
      networkPassphrase: PASS,
      now: NOW,
    });
    expect(report.dead).toBe(2);
    expect(report.lockedReserveXlm).toBe(2);
    expect(report.live).toBe(0);
  });

  it('classifies boundaries directly', () => {
    expect(
      classifyPreAuthEnvelope({ sequence: 101n, minTime: 0n, maxTime: 0n }, 100n, 1_000n).status,
    ).toBe('valid');
    expect(
      classifyPreAuthEnvelope({ sequence: 100n, minTime: 0n, maxTime: 0n }, 100n, 1_000n).status,
    ).toBe('invalidated');
    expect(
      classifyPreAuthEnvelope(
        { sequence: 102n, minSeqNum: 100n, minTime: 0n, maxTime: 0n },
        100n,
        1_000n,
      ).status,
    ).toBe('valid');
  });
});

describe('snapshots and reports', () => {
  it('parses and validates a snapshot', () => {
    expect(
      parsePreAuthAccountSnapshot({ account_id: ACCOUNT, sequence: 100, signers: [] }),
    ).toMatchObject({ account_id: ACCOUNT, sequence: '100' });
    expect(() => parsePreAuthAccountSnapshot(null)).toThrow(/expected a Horizon/);
    expect(() => parsePreAuthAccountSnapshot({ account_id: 'bad', sequence: '1' })).toThrow(
      /G\.\.\./,
    );
    expect(() => parsePreAuthAccountSnapshot({ account_id: ACCOUNT, sequence: 'x' })).toThrow(
      /sequence/,
    );
    expect(() =>
      parsePreAuthAccountSnapshot({ account_id: ACCOUNT, sequence: '1', signers: 'no' }),
    ).toThrow(/signers/);
  });

  it('reads an account from Horizon', async () => {
    const fetchImpl = (async () =>
      new Response(
        JSON.stringify({
          account_id: ACCOUNT,
          sequence: '100',
          signers: [{ key: ACCOUNT, weight: 1 }],
        }),
        { status: 200 },
      )) as unknown as typeof fetch;
    const snapshot = await fetchAccountForPreAuthAudit(
      ACCOUNT,
      'https://horizon-testnet.stellar.org/',
      fetchImpl,
    );
    expect(snapshot.account_id).toBe(ACCOUNT);
    expect(snapshot.sequence).toBe('100');
    await expect(fetchAccountForPreAuthAudit('bad', 'https://h', fetchImpl)).rejects.toThrow(
      /G\.\.\./,
    );
    const failing = (async () => new Response('nope', { status: 500 })) as unknown as typeof fetch;
    await expect(fetchAccountForPreAuthAudit(ACCOUNT, 'https://h', failing)).rejects.toThrow(
      /HTTP 500/,
    );
  });

  it('renders text and JSON-friendly reports', () => {
    const xdr = envelope(90n);
    const report = auditPreAuthTxSigners({
      account: account('100', [{ key: sn(xdr), weight: 1 }]),
      envelopes: [{ id: 'old', xdr }],
      networkPassphrase: PASS,
      now: NOW,
    });
    const text = renderPreAuthReport(report);
    expect(text).toContain('PreAuthTx audit:');
    expect(text).toContain('locked reserve: 0.5 XLM');
    expect(text).toContain('SetOptionsOp');
    expect(JSON.parse(JSON.stringify(report)).signers[0].status).toBe('invalidated');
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
  dir = await mkdtemp(join(tmpdir(), 'preauth-cli-'));
  await writeFile(join(dir, 'tx.xdr'), envelope(101n, { maxTime: String(NOW + 3600) }) + '\n');
  await writeFile(join(dir, 'dead.xdr'), envelope(90n) + '\n');
  await mkdir(join(dir, 'txs'));
  await writeFile(join(dir, 'txs', 'good.xdr'), envelope(101n, { maxTime: String(NOW + 3600) }));
  await writeFile(join(dir, 'txs', 'dead.xdr'), envelope(90n));
});

afterAll(async () => {
  await rm(dir, { recursive: true, force: true });
});

describe('audit-preauth CLI', () => {
  it('exits 0 for a live signer matched against a tx directory', async () => {
    const xdr = envelope(101n, { maxTime: String(NOW + 3600) });
    const key = sn(xdr);
    await writeFile(join(dir, 'live.json'), JSON.stringify(account('100', [{ key, weight: 1 }])));
    const { code, stdout } = await cli([
      'audit-preauth',
      '--account',
      ACCOUNT,
      '--snapshot',
      'live.json',
      '--tx-dir',
      'txs',
      '--network',
      'testnet',
      '--now',
      String(NOW),
    ]);
    expect(code).toBe(0);
    expect(stdout).toContain('valid');
  });

  it('exits 1 for a dead signer and prints JSON with --json', async () => {
    const xdr = envelope(90n);
    const key = sn(xdr);
    await writeFile(join(dir, 'dead.json'), JSON.stringify(account('100', [{ key, weight: 1 }])));
    const { code, stdout } = await cli([
      'audit-preauth',
      '--account',
      ACCOUNT,
      '--snapshot',
      'dead.json',
      '--tx-dir',
      'txs',
      '--network',
      'testnet',
      '--now',
      String(NOW),
      '--json',
    ]);
    expect(code).toBe(1);
    expect(JSON.parse(stdout).signers[0].status).toBe('invalidated');
  });

  it('exits 2 for usage errors', async () => {
    expect((await cli(['audit-preauth'])).code).toBe(2);
    expect(
      (await cli(['audit-preauth', '--account', ACCOUNT, '--snapshot', 'dead.json', '--unknown']))
        .code,
    ).toBe(2);
    expect((await cli(['audit-preauth', '--account', 'bad', '--snapshot', 'dead.json'])).code).toBe(
      2,
    );
    expect(
      (
        await cli([
          'audit-preauth',
          '--account',
          ACCOUNT,
          '--snapshot',
          'missing.json',
          '--network',
          'testnet',
        ])
      ).code,
    ).toBe(2);
  });

  it('is described in --help', async () => {
    const { stdout } = await cli(['--help']);
    expect(stdout).toContain('audit-preauth');
  });
});

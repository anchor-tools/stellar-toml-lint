import { describe, expect, it } from 'vitest';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { createServer } from 'node:http';
import type { AddressInfo } from 'node:net';
import {
  Account,
  Keypair,
  Networks,
  Operation,
  TransactionBuilder,
  xdr,
} from '@stellar/stellar-base';

const run = promisify(execFile);
const here = dirname(fileURLToPath(import.meta.url));
const CLI = join(here, '..', 'dist', 'cli.js');

async function cli(args: string[]): Promise<{ code: number; stdout: string; stderr: string }> {
  try {
    const { stdout, stderr } = await run('node', [CLI, ...args], {
      env: { ...process.env, NO_COLOR: '1' },
    });
    return { code: 0, stdout, stderr };
  } catch (error) {
    const e = error as { code?: number; stdout?: string; stderr?: string };
    return { code: e.code ?? 1, stdout: e.stdout ?? '', stderr: e.stderr ?? '' };
  }
}

function feeBumpXdr(): string {
  const user = Keypair.random();
  const sponsor = Keypair.random();
  const inner = new TransactionBuilder(new Account(user.publicKey(), '1'), {
    fee: '100',
    networkPassphrase: Networks.TESTNET,
  })
    .addOperation(Operation.bumpSequence({ bumpTo: '2' }))
    .setTimeout(30)
    .build();
  inner.sign(user);
  const bump = TransactionBuilder.buildFeeBumpTransaction(sponsor, '200', inner, Networks.TESTNET);
  bump.sign(sponsor);
  return bump.toXDR();
}

function resultXdr(code: xdr.TransactionResultResult): string {
  return new xdr.TransactionResult({
    feeCharged: xdr.Int64.fromString('100'),
    result: code,
    ext: new xdr.TransactionResultExt(0),
  }).toXDR('base64');
}

const VALIDATOR_KEY = 'GDKXE2OZMJIPOSLNA6N6F2BVCI3O777I2OOCENUJRM466I5DZ7FL7WY';
const NETWORK = 'Public Global Stellar Network ; September 2015';
const SECRET = 'SAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA';

describe('audit CLI commands', () => {
  it('audits a fee-bump envelope and rejects bad usage', async () => {
    const ok = await cli([
      'audit-feebump',
      '--xdr',
      feeBumpXdr(),
      '--max-fee-xlm',
      '100',
      '--network-passphrase',
      Networks.TESTNET,
    ]);
    expect(ok.code).toBe(0);
    expect(JSON.parse(ok.stdout).ok).toBe(true);

    const missing = await cli(['audit-feebump']);
    expect(missing.code).toBe(2);
    expect(missing.stderr).toContain('--xdr');

    const unknown = await cli(['audit-feebump', '--nope', 'x']);
    expect(unknown.code).toBe(2);
    expect(unknown.stderr).toContain('Unknown option');

    const positional = await cli(['audit-feebump', 'extra']);
    expect(positional.code).toBe(2);
    expect(positional.stderr).toContain('positional');
  });

  it('audits stellar-core.cfg against stellar.toml and redacts NODE_SEED', async () => {
    const dir = await mkdtemp(join(tmpdir(), 'stl-core-'));
    try {
      const cfgPath = join(dir, 'stellar-core.cfg');
      const tomlPath = join(dir, 'stellar.toml');
      await writeFile(
        cfgPath,
        [
          `NETWORK_PASSPHRASE="${NETWORK}"`,
          `NODE_SEED="${SECRET}"`,
          'NODE_IS_VALIDATOR=true',
          'QUORUM_SET=["$self"]',
          '[HISTORY.example]',
          'get="curl -sf https://history.example.com/{0} -o {1}"',
          'put="cp {0} /var/lib/history/{1}"',
          '[[HOME_DOMAINS]]',
          'HOME_DOMAIN="example.com"',
          '[[VALIDATORS]]',
          'NAME="v1"',
          'HOME_DOMAIN="example.com"',
          `PUBLIC_KEY="${VALIDATOR_KEY}"`,
          'ADDRESS="core.example.com:11625"',
        ].join('\n'),
      );
      await writeFile(
        tomlPath,
        [
          `NETWORK_PASSPHRASE="${NETWORK}"`,
          '[[VALIDATORS]]',
          'ALIAS="v1"',
          `PUBLIC_KEY="${VALIDATOR_KEY}"`,
          'HOST="core.example.com:11625"',
          'HOME_DOMAIN="example.com"',
          'HISTORY="https://history.example.com/{0}"',
          '[[HOME_DOMAINS]]',
          'HOME_DOMAIN="example.com"',
        ].join('\n'),
      );
      const result = await cli(['audit-core-cfg', '--core-cfg', cfgPath, '--toml', tomlPath]);
      expect(result.code).toBe(0);
      expect(result.stdout).not.toContain(SECRET);
      expect(JSON.parse(result.stdout)).toMatchObject({ ok: true, secretRedacted: true });

      const missing = await cli(['audit-core-cfg', '--core-cfg', cfgPath]);
      expect(missing.code).toBe(2);
      expect(missing.stderr).toContain('--toml');
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });

  it('audits Horizon async support and decodes result XDR', async () => {
    const server = createServer((req, res) => {
      if (req.url === '/') {
        res.setHeader('content-type', 'application/json');
        res.end(
          JSON.stringify({
            _links: { transactions_async: { href: 'https://horizon.example/transactions_async' } },
          }),
        );
        return;
      }
      res.statusCode = 404;
      res.end('not found');
    });
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    const port = (server.address() as AddressInfo).port;
    try {
      const ok = await cli([
        'audit-horizon-async',
        '--horizon-url',
        `http://127.0.0.1:${port}`,
        '--result-xdr',
        resultXdr(xdr.TransactionResultResult.txSuccess([])),
      ]);
      expect(ok.code).toBe(0);
      const report = JSON.parse(ok.stdout);
      expect(report.support.supported).toBe(true);
      expect(report.result.code).toBe('txSuccess');

      const failed = await cli([
        'audit-horizon-async',
        '--result-xdr',
        resultXdr(xdr.TransactionResultResult.txFailed([])),
      ]);
      expect(failed.code).toBe(1);

      const neither = await cli(['audit-horizon-async']);
      expect(neither.code).toBe(2);
      expect(neither.stderr).toContain('requires');
    } finally {
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
  });

  it('audits orderbook depth from a local Horizon server', async () => {
    const server = createServer((req, res) => {
      if (req.url?.startsWith('/order_book')) {
        res.setHeader('content-type', 'application/json');
        res.end(
          JSON.stringify({
            bids: [{ price: '0.999', amount: '10000' }],
            asks: [{ price: '1.001', amount: '10000' }],
          }),
        );
        return;
      }
      res.statusCode = 404;
      res.end('not found');
    });
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    const port = (server.address() as AddressInfo).port;
    const dir = await mkdtemp(join(tmpdir(), 'stl-orderbook-'));
    try {
      const tomlPath = join(dir, 'stellar.toml');
      await writeFile(
        tomlPath,
        ['[[CURRENCIES]]', 'code="USD"', `issuer="${VALIDATOR_KEY}"`, 'status="live"'].join('\n'),
      );
      const result = await cli([
        'audit-orderbook',
        '--toml',
        tomlPath,
        '--horizon-url',
        `http://127.0.0.1:${port}`,
      ]);
      expect(result.code).toBe(0);
      const report = JSON.parse(result.stdout);
      expect(report.assets[0].health).toBe('Healthy');
      expect(report.findings).toEqual([]);

      const missing = await cli(['audit-orderbook']);
      expect(missing.code).toBe(2);
      expect(missing.stderr).toContain('requires');
    } finally {
      await new Promise<void>((resolve) => server.close(() => resolve()));
      await rm(dir, { recursive: true, force: true });
    }
  });
});

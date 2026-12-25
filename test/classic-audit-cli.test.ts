import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Claimant, Keypair } from '@stellar/stellar-base';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { runAuditCommand } from '../src/horizon/auditCommands.js';

const account = Keypair.random().publicKey();
let stdout = '';
let stderr = '';
let dir = '';
let urls: string[] = [];

beforeEach(async () => {
  stdout = stderr = '';
  urls = [];
  dir = await mkdtemp(join(tmpdir(), 'classic-audit-'));
  vi.spyOn(process.stdout, 'write').mockImplementation(
    (chunk) => ((stdout += String(chunk)), true),
  );
  vi.spyOn(process.stderr, 'write').mockImplementation(
    (chunk) => ((stderr += String(chunk)), true),
  );
  vi.stubGlobal('fetch', async (url: unknown) => {
    urls.push(String(url));
    if (String(url).endsWith('stellar.toml')) {
      return new Response(`[[CURRENCIES]]\ncode="USDC"\nissuer="${account}"\n`);
    }
    return new Response('{}', { status: 404 });
  });
});

afterEach(async () => {
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
  await rm(dir, { recursive: true, force: true });
});

describe('classic audit commands', () => {
  it('audit-claimables solves XDR and crawls declared accounts', async () => {
    const dead = Claimant.predicateBeforeAbsoluteTime('5').toXDR('base64');
    expect(await runAuditCommand(['audit-claimables', '--xdr', dead])).toBe(1);
    expect(JSON.parse(stdout).predicate.status).toBe('expired');

    const toml = join(dir, 'stellar.toml');
    await writeFile(toml, `ACCOUNTS=["${account}"]\n`);
    const args = ['audit-claimables', '--toml', toml, '--horizon-url', 'https://h.test'];
    expect(await runAuditCommand(args)).toBe(0);
    expect(urls[0]).toContain(`https://h.test/claimable_balances?sponsor=${account}`);

    await writeFile(toml, 'VERSION="2.0.0"\n');
    expect(await runAuditCommand(['audit-claimables', '--toml', toml])).toBe(2);
    expect(stderr).toContain('no ACCOUNTS');
    expect(await runAuditCommand(['audit-claimables'])).toBe(2);
  });

  it('audit-amm-pools reads the domain and validates prices', async () => {
    const args = ['audit-amm-pools', '--domain', 'anchor.test'];
    expect(await runAuditCommand([...args, '--usd-price', 'native=0.1'])).toBe(0);
    expect(urls[0]).toBe('https://anchor.test/.well-known/stellar.toml');
    expect(JSON.parse(stdout).pairsChecked).toBe(1);
    expect(await runAuditCommand([...args, '--usd-price', 'native'])).toBe(2);
    expect(await runAuditCommand(['audit-amm-pools'])).toBe(2);
  });

  it('audit-sdex-offers validates its flags', async () => {
    const args = ['audit-sdex-offers', '--account', account];
    const limits = ['--max-spread-bps', '50', '--max-age-hours', '1', '--min-amount', '1'];
    expect(await runAuditCommand([...args, ...limits])).toBe(0);
    expect(JSON.parse(stdout).offersChecked).toBe(0);
    expect(await runAuditCommand([...args, '--max-spread-bps', '1.5'])).toBe(2);
    expect(await runAuditCommand(['audit-sdex-offers', '--xdr', 'bad'])).toBe(2);
    expect(await runAuditCommand(['audit-sdex-offers'])).toBe(2);
  });
});

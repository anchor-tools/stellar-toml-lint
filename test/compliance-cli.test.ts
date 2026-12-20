import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { execFile } from 'node:child_process';
import { generateKeyPairSync } from 'node:crypto';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { promisify } from 'node:util';
import { fileURLToPath } from 'node:url';

const run = promisify(execFile);
const cliPath = fileURLToPath(new URL('../dist/cli.js', import.meta.url));
let directory: string;
const file = (name: string) => join(directory, name);
async function cli(args: string[]) {
  try {
    const result = await run(process.execPath, [cliPath, ...args]);
    return { code: 0, ...result };
  } catch (error) {
    const result = error as { code: number; stdout: string; stderr: string };
    return result;
  }
}
beforeAll(async () => {
  directory = await mkdtemp(join(tmpdir(), 'stellar-compliance-'));
  const keys = generateKeyPairSync('ed25519');
  await writeFile(file('private.pem'), keys.privateKey.export({ format: 'pem', type: 'pkcs8' }));
  await writeFile(file('public.pem'), keys.publicKey.export({ format: 'pem', type: 'spki' }));
  await writeFile(
    file('liabilities.json'),
    JSON.stringify([{ accountHash: 'a'.repeat(64), assetCode: 'USD', balanceStroops: '100' }]),
  );
  await writeFile(
    file('reserves.json'),
    JSON.stringify([{ source: 'bank', assetCode: 'USD', totalStroops: '100' }]),
  );
  await writeFile(
    file('schedule.json'),
    JSON.stringify({
      rail: 'FEDWIRE',
      timezone: 'America/New_York',
      cutoff: '17:00',
      business_day_offset: 0,
      holidays: ['2026-01-01', '2027-01-01'],
    }),
  );
  await writeFile(
    file('sanctions.json'),
    JSON.stringify({
      provider: { name: 'Partner', policy_url: 'https://partner.example/policy', sla: 'P1D' },
      regulated_fiat_corridor: true,
      fail_open: false,
      watchlists: ['OFAC_SDN', 'UN_SC', 'EU_CFSP', 'UK_OFSI'].map((list) => ({
        list,
        refresh_interval: 'PT1H',
        last_refreshed_at: '2026-06-01T11:30:00Z',
        snapshot_sha256: 'b'.repeat(64),
      })),
    }),
  );
  await writeFile(
    file('stellar.toml'),
    `KYC_SERVER = "https://1.1.1.1/customer"
[DOCUMENTATION]
ORG_DPO_EMAIL = "dpo@example.org"
[COMPLIANCE.DATA_GOVERNANCE]
storage_regions = ["US"]
retention_period = "P7Y"
deletion_after_closure = "P7Y"
`,
  );
  await writeFile(file('geoip.json'), '{"1.1.1.1":"US"}');
  await writeFile(file('invalid.json'), '{}');
  await writeFile(
    file('jurisdictions.json'),
    JSON.stringify({
      stellar_toml: { allowed_countries: ['US', 'GB'], blocked_countries: ['KP'] },
      sep24: { country_codes: ['US', 'GB'] },
      sep38: { country_codes: ['USA', 'GBR'] },
    }),
  );
  await writeFile(
    file('jurisdictions-bad.json'),
    JSON.stringify({
      allowed_countries: ['UK', 'KP'],
    }),
  );
  await writeFile(
    file('fee-info.json'),
    JSON.stringify({
      deposit: {
        USDC: { min_amount: '10', max_amount: '1000', fee_fixed: '1', fee_percent: '0.5' },
      },
    }),
  );
  await writeFile(
    file('fee-info-bad.json'),
    JSON.stringify({
      deposit: {
        USDC: { min_amount: '5', max_amount: '1000', fee_fixed: '6' },
      },
    }),
  );
  await writeFile(
    file('tax-ledger.json'),
    JSON.stringify([
      {
        timestamp: '2026-01-01T00:00:00Z',
        ledger_sequence: 1,
        operation_index: 0,
        type: 'acquisition',
        asset: 'native',
        quantity: '10',
        cost_basis: '10',
        fee_asset: 'native',
        fee_amount: '0.00001',
        valuation_currency: 'USD',
      },
      {
        timestamp: '2026-01-02T00:00:00Z',
        ledger_sequence: 2,
        operation_index: 0,
        type: 'disposal',
        asset: 'native',
        quantity: '5',
        proceeds: '8',
        fee_asset: 'native',
        fee_amount: '0.00001',
        valuation_currency: 'USD',
      },
    ]),
  );
});
afterAll(async () => {
  await rm(directory, { recursive: true, force: true });
});

describe('built compliance CLI', () => {
  it('documents all four opt-in commands', async () => {
    const result = await cli(['--help']);
    expect(result.code).toBe(0);
    for (const command of [
      'verify-redemption-sla',
      'audit-sanctions-cadence',
      'audit-data-residency',
      'verify-jurisdictions',
      'audit-fee-bounds',
      'verify-bank-id',
      'audit-tax-export',
      'pol build',
      'pol verify',
    ])
      expect(result.stdout).toContain(command);
    expect((await cli(['pol', '--help'])).code).toBe(0);
  });
  it('computes a deterministic settlement ETA and exposes schedule findings', async () => {
    const result = await cli([
      'verify-redemption-sla',
      '--file',
      file('schedule.json'),
      '--at',
      '2026-03-06T23:00:00Z',
    ]);
    expect(result.code).toBe(0);
    expect(JSON.parse(result.stdout).settlementEta).toBe('2026-03-09T21:00:00.000Z');
    const invalid = await cli(['verify-redemption-sla', '--file', file('invalid.json')]);
    expect(invalid.code).toBe(1);
    expect(JSON.parse(invalid.stdout).settlementEta).toBeNull();
  });
  it('checks fresh and stale sanctions attestations with explicit clock and limits', async () => {
    const args = [
      'audit-sanctions-cadence',
      '--file',
      file('sanctions.json'),
      '--max-refresh-hours',
      '24',
      '--at',
    ];
    expect((await cli([...args, '2026-06-01T12:00:00Z'])).code).toBe(0);
    const stale = await cli([...args, '2026-06-02T12:00:00Z']);
    expect(stale.code).toBe(1);
    expect(JSON.parse(stale.stdout).findings[0].rule).toBe('sanctions/stale-watchlist');
  });
  it('audits local TOML using a country evidence map without external lookups', async () => {
    const result = await cli([
      'audit-data-residency',
      '--file',
      file('stellar.toml'),
      '--geoip',
      file('geoip.json'),
      '--at',
      '2026-06-01T12:00:00Z',
      '--aml-minimum',
      'P5Y',
    ]);
    expect(result.code).toBe(0);
    expect(JSON.parse(result.stdout)).toMatchObject({
      ok: true,
      kycHostname: '1.1.1.1',
      declaredStorageRegions: ['US'],
    });
  });
  it('builds a signed bundle, verifies one customer receipt and rejects tampering', async () => {
    const build = await cli([
      'pol',
      'build',
      '--liabilities',
      file('liabilities.json'),
      '--signing-key',
      file('private.pem'),
    ]);
    expect(build.code).toBe(0);
    expect(build.stdout).not.toContain('PRIVATE KEY');
    const receipt = JSON.parse(build.stdout).receipts[0];
    await writeFile(file('receipt.json'), JSON.stringify(receipt));
    const verify = [
      'pol',
      'verify',
      '--receipt',
      file('receipt.json'),
      '--public-key',
      file('public.pem'),
      '--reserves',
      file('reserves.json'),
    ];
    const valid = await cli(verify);
    expect(valid.code).toBe(0);
    expect(JSON.parse(valid.stdout).liabilitySum).toBe('100');
    receipt.leaf.balanceStroops = '101';
    await writeFile(file('receipt.json'), JSON.stringify(receipt));
    const invalid = await cli(verify);
    expect(invalid.code).toBe(1);
    expect(JSON.parse(invalid.stdout).ok).toBe(false);
  });
  it('writes receipt bundles only to new files', async () => {
    const args = [
      'pol',
      'build',
      '--liabilities',
      file('liabilities.json'),
      '--signing-key',
      file('private.pem'),
      '--out',
      file('bundle.json'),
    ];
    expect((await cli(args)).code).toBe(0);
    const original = await readFile(file('bundle.json'), 'utf8');
    expect((await cli(args)).code).toBe(2);
    expect(await readFile(file('bundle.json'), 'utf8')).toBe(original);
  });
  it.each([
    ['pol'],
    ['pol', 'unknown'],
    ['pol', 'build'],
    ['pol', 'verify'],
    ['audit-data-residency'],
    ['audit-data-residency', '--file', 'a', '--domain', 'b'],
    ['audit-data-residency', '--domain', 'example.org/private'],
    ['verify-redemption-sla', '--unknown'],
    ['verify-redemption-sla', '--file'],
    ['verify-redemption-sla', '--file', '--at'],
    ['verify-redemption-sla', '--file', 'a', '--file', 'b'],
    ['audit-sanctions-cadence', '--file', 'a', '--at', 'not a timestamp'],
    ['audit-sanctions-cadence', '--file', 'a', '--max-refresh-hours', '0'],
    ['verify-jurisdictions'],
    ['audit-fee-bounds'],
    ['verify-bank-id'],
    ['audit-tax-export', '--file', 'a', '--method', 'INVALID'],
  ])('returns usage errors for %j', async (...args) => {
    const result = await cli(args);
    expect(result.code).toBe(2);
    expect(result.stderr.length).toBeGreaterThan(0);
  });
  it('runs verify-jurisdictions in strict mode', async () => {
    const jOk = await cli([
      'verify-jurisdictions',
      '--file',
      file('jurisdictions.json'),
      '--strict',
    ]);
    expect(jOk.code).toBe(0);
    expect(JSON.parse(jOk.stdout).ok).toBe(true);

    const jBad = await cli([
      'verify-jurisdictions',
      '--file',
      file('jurisdictions-bad.json'),
      '--strict',
    ]);
    expect(jBad.code).toBe(1);
    expect(JSON.parse(jBad.stdout).ok).toBe(false);
  });
  it('runs audit-fee-bounds on valid and negative-payout fee schedules', async () => {
    const fOk = await cli(['audit-fee-bounds', '--file', file('fee-info.json')]);
    expect(fOk.code).toBe(0);
    expect(JSON.parse(fOk.stdout).ok).toBe(true);

    const fBad = await cli(['audit-fee-bounds', '--file', file('fee-info-bad.json')]);
    expect(fBad.code).toBe(1);
    expect(JSON.parse(fBad.stdout).ok).toBe(false);
  });
  it('runs verify-bank-id for IBAN and BIC vectors', async () => {
    const bankOk = await cli([
      'verify-bank-id',
      '--iban',
      'DE89370400440532013000',
      '--bic',
      'DEUTDEFF',
    ]);
    expect(bankOk.code).toBe(0);
    expect(JSON.parse(bankOk.stdout).ok).toBe(true);

    const bankBad = await cli(['verify-bank-id', '--iban', 'DE88370400440532013000']);
    expect(bankBad.code).toBe(1);
    expect(JSON.parse(bankBad.stdout).ok).toBe(false);
  });
  it('runs audit-tax-export with FIFO lot matching', async () => {
    const taxOk = await cli([
      'audit-tax-export',
      '--file',
      file('tax-ledger.json'),
      '--method',
      'FIFO',
    ]);
    expect(taxOk.code).toBe(0);
    expect(JSON.parse(taxOk.stdout).ok).toBe(true);
  });
});

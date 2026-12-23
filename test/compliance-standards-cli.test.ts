import { execFile } from 'node:child_process';
import { mkdtemp, writeFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { promisify } from 'node:util';
import { fileURLToPath } from 'node:url';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
const execute = promisify(execFile);
let directory: string;
const cliPath = fileURLToPath(new URL('../dist/cli.js', import.meta.url));
const file = (name: string) => join(directory, name);
async function cli(args: string[]) {
  try {
    return {
      code: 0,
      ...(await execute(process.execPath, [cliPath, ...args], { timeout: 30000 })),
    };
  } catch (error) {
    return error as { code: number; stdout: string; stderr: string };
  }
}
const lei = '5493001KJTIIGC8Y1R12';
beforeAll(async () => {
  directory = await mkdtemp(join(tmpdir(), 'standards-cli-'));
  await writeFile(
    file('stellar.toml'),
    `[DOCUMENTATION]\nORG_LEI="${lei}"\nORG_NAME="Example Bank"\nORG_LICENSING_AUTHORITY="Example Authority"\nORG_PHYSICAL_ADDRESS="Road, GB"\n[COMPLIANCE.MICA]\nwhitepaper_url="https://issuer.example/paper"\nlicensing_id="EXAMPLE"\nredemption_at_par=true\nredemption_policy_url="https://issuer.example/redeem"\nreserve_composition_url="https://issuer.example/reserves"\ncomplaints_email="complaints@issuer.example"\n[[CURRENCIES]]\ncode="USDX"\nanchor_asset_type="fiat"\nanchor_asset="USD"\ndisplay_decimals=2\n`,
  );
  await writeFile(
    file('bad.toml'),
    '[[CURRENCIES]]\ncode="JPY-TOKEN"\nanchor_asset_type="fiat"\nanchor_asset="JPY"\ndisplay_decimals=2\n',
  );
  await writeFile(
    file('quotes.json'),
    JSON.stringify({
      quotes: [
        { buy_asset: 'iso4217:EUR', sell_asset: 'stellar:USDX:issuer' },
        ['iso4217:JPY', 'iso4217:EUR'],
        null,
        42,
      ],
    }),
  );
  await writeFile(file('bad-quotes.json'), JSON.stringify({ buy_asset: 'iso4217:BAD' }));
  await writeFile(
    file('gleif.json'),
    JSON.stringify({
      data: {
        id: lei,
        attributes: {
          lei,
          entity: {
            legalName: { name: 'Example Bank' },
            jurisdiction: 'GB',
            legalAddress: { country: 'GB' },
          },
          registration: { status: 'ISSUED', nextRenewalDate: '2027-06-01T00:00:00Z' },
        },
      },
    }),
  );
  const xml =
    '<Document xmlns="urn:iso:std:iso:20022:tech:xsd:pacs.008.001.08"><FIToFICstmrCdtTrf><GrpHdr><MsgId>Example</MsgId></GrpHdr><CdtTrfTxInf><PmtId><EndToEndId>Invoice</EndToEndId><UETR>123e4567-e89b-42d3-a456-426614174000</UETR></PmtId><IntrBkSttlmAmt Ccy="USD">10.00</IntrBkSttlmAmt><Dbtr><Nm>Sender</Nm></Dbtr><Cdtr><Nm>Recipient</Nm></Cdtr></CdtTrfTxInf></FIToFICstmrCdtTrf></Document>';
  await writeFile(file('payment.xml'), xml);
  await writeFile(
    file('xxe.xml'),
    '<!DOCTYPE Document [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>' + xml,
  );
});
afterAll(async () => {
  await rm(directory, { recursive: true, force: true });
});
describe('standards CLI built artifacts', () => {
  it('lists all four commands', async () => {
    const result = await cli(['--help']);
    expect(result.code).toBe(0);
    for (const name of ['audit-mica', 'verify-lei', 'verify-iso4217', 'verify-iso20022'])
      expect(result.stdout).toContain(name);
  });
  it('reports MiCA JSON and Markdown with unconfirmed offline reachability', async () => {
    const result = await cli(['audit-mica', file('stellar.toml'), '--at', '2026-12-18T00:00:00Z']);
    expect(result.code).toBe(1);
    expect(JSON.parse(result.stdout)).toMatchObject({
      complete: false,
      currencies: [{ classification: 'EMT', whitepaperReachable: null }],
    });
    const markdown = await cli([
      'audit-mica',
      '--file',
      file('stellar.toml'),
      '--format',
      'markdown',
    ]);
    expect(markdown.stdout).toContain('# MiCA technical readiness');
    expect(markdown.stdout).toContain('unconfirmed');
  });
  it('verifies LEI arithmetic offline and recorded GLEIF evidence explicitly', async () => {
    const offline = await cli(['verify-lei', '--lei', lei]);
    expect(offline.code).toBe(0);
    expect(JSON.parse(offline.stdout)).toMatchObject({
      checksumValid: true,
      complete: false,
      registrationVerified: false,
    });
    const recorded = await cli([
      'verify-lei',
      '--lei',
      lei,
      '--online',
      '--gleif',
      file('gleif.json'),
      '--toml',
      file('stellar.toml'),
      '--at',
      '2026-12-18T00:00:00Z',
    ]);
    expect(recorded.code).toBe(0);
    expect(JSON.parse(recorded.stdout)).toMatchObject({
      complete: true,
      registrationVerified: true,
    });
    expect((await cli(['verify-lei', '--lei', 'bad'])).code).toBe(1);
  });
  it('validates TOML currencies and all supplied iso4217 fixture identifiers offline', async () => {
    const good = await cli([
      'verify-iso4217',
      file('stellar.toml'),
      '--quotes',
      file('quotes.json'),
    ]);
    expect(good.code).toBe(0);
    expect(JSON.parse(good.stdout).quoteIdentifiersChecked).toEqual(['iso4217:EUR', 'iso4217:JPY']);
    expect((await cli(['verify-iso4217', file('bad.toml')])).code).toBe(1);
    expect(
      (await cli(['verify-iso4217', file('stellar.toml'), '--quotes', file('bad-quotes.json')]))
        .code,
    ).toBe(1);
  });
  it('maps bank XML against TOML while rejecting DTDs', async () => {
    const good = await cli([
      'verify-iso20022',
      '--xml',
      file('payment.xml'),
      '--toml',
      file('stellar.toml'),
      '--rounding-policy',
      'reject',
    ]);
    expect(good.code).toBe(0);
    expect(JSON.parse(good.stdout).mappings[0]).toMatchObject({
      stellarAssetCodes: ['USDX'],
      memo: { type: 'MEMO_TEXT', value: 'Invoice' },
    });
    const bad = await cli(['verify-iso20022', '--xml', file('xxe.xml')]);
    expect(bad.code).toBe(1);
    expect(JSON.parse(bad.stdout).findings[0].message).toContain('DTD');
  });
  it.each(
    [
      ['audit-mica', '--format', 'invalid'],
      ['audit-mica', '--quotes', 'quotes.json'],
      ['verify-iso4217', '--online'],
      ['verify-iso4217', '--at', '2026-12-18T00:00:00Z'],
      ['verify-iso4217', '--format', 'markdown'],
    ].map((args) => [args]),
  )('rejects unsupported mode combinations %s', async (args) => {
    expect((await cli([args[0]!, file('stellar.toml'), ...args.slice(1)])).code).not.toBe(0);
  });
  it('rejects duplicate file sources and invalid rounding policy', async () => {
    expect(
      (await cli(['audit-mica', file('stellar.toml'), '--file', file('stellar.toml')])).code,
    ).not.toBe(0);
    expect(
      (await cli(['verify-iso20022', '--xml', file('payment.xml'), '--rounding-policy', 'ceiling']))
        .code,
    ).not.toBe(0);
  });
  it('exports the classes and dated registry from the package entry', async () => {
    const api = await import(new URL('../dist/index.js', import.meta.url).href);
    for (const name of [
      'MicaComplianceValidator',
      'LeiComplianceVerifier',
      'Iso4217CurrencyValidator',
      'Iso20022MappingVerifier',
      'leiCheckDigits',
    ])
      expect(typeof (api as any)[name]).toBe('function');
    expect(api.ISO4217_SNAPSHOT_DATE).toBe('2026-12-18');
  });
});

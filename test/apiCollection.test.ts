import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { ApiCollectionExporter } from '../src/generators/apiCollection.js';

const MULTI_SEP_TOML = `
NETWORK_PASSPHRASE = "Public Global Stellar Network ; September 2015"
SIGNING_KEY = "GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN"
FEDERATION_SERVER = "https://anchor.example.com/federation"
WEB_AUTH_ENDPOINT = "https://anchor.example.com/auth"
TRANSFER_SERVER = "https://anchor.example.com/sep6"
TRANSFER_SERVER_SEP0024 = "https://anchor.example.com/sep24"
DIRECT_PAYMENT_SERVER = "https://anchor.example.com/sep31"
ANCHOR_QUOTE_SERVER = "https://anchor.example.com/sep38"
KYC_SERVER = "https://anchor.example.com/sep12"

[DOCUMENTATION]
ORG_NAME = "Global Stellar Anchor"
ORG_URL = "https://anchor.example.com"

[[CURRENCIES]]
code = "USDC"
issuer = "GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN"

[[CURRENCIES]]
code = "EURC"
issuer = "GDHU6WRG4IEQXM5NZ4BMPKOXHW76MZM4Y2IEMFDVXBSDP6SJY4ITNPP2"
`;

describe('ApiCollectionExporter', () => {
  const tempDirs: string[] = [];

  afterEach(() => {
    for (const dir of tempDirs.splice(0)) {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('exports valid Postman Collection v2.1 across all SEP services and currencies', () => {
    const exporter = new ApiCollectionExporter();
    const col = exporter.exportPostmanFromToml(MULTI_SEP_TOML, { deterministic: true });

    expect(col.info.schema).toBe(
      'https://schema.getpostman.com/json/collection/v2.1.0/collection.json',
    );
    expect(col.info.name).toBe('Global Stellar Anchor');

    const varKeys = col.variable.map((v) => v.key);
    expect(varKeys).toContain('base_url');
    expect(varKeys).toContain('jwt_token');
    expect(varKeys).toContain('asset_code');

    // Never embeds real secret keys
    const serialized = JSON.stringify(col);
    expect(serialized).toContain('REPLACE_WITH_SEP10_JWT');
    expect(serialized).not.toMatch(/\bS[A-Z2-7]{55}\b/);

    const folderNames = col.item.map((f) => f.name);
    expect(folderNames).toEqual([
      'SEP-1 Stellar Info',
      'SEP-2 Federation',
      'SEP-10 Web Authentication',
      'SEP-6 Transfer Server',
      'SEP-24 Interactive',
      'SEP-31 Direct Payment',
      'SEP-38 Quotes',
      'SEP-12 KYC',
    ]);

    // Deterministic UUID matches across runs
    const col2 = exporter.exportPostmanFromToml(MULTI_SEP_TOML, { deterministic: true });
    expect(col2.info._postman_id).toBe(col.info._postman_id);

    // Non-deterministic generates a valid UUID
    const colRandom = exporter.exportPostmanFromToml(MULTI_SEP_TOML, { deterministic: false });
    expect(colRandom.info._postman_id).toMatch(
      /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i,
    );
  });

  it('omits unavailable SEP endpoints cleanly on minimal stellar.toml', () => {
    const exporter = new ApiCollectionExporter();
    const col = exporter.exportPostmanFromToml('VERSION = "2.0.0"\n', { deterministic: true });

    expect(col.item).toHaveLength(1);
    expect(col.item[0]!.name).toBe('SEP-1 Stellar Info');
    expect(col.info.name).toBe('Stellar Anchor API');
  });

  it('exports Bruno workspace (.bru) files and writes them to disk', () => {
    const exporter = new ApiCollectionExporter();
    const ws = exporter.exportBrunoFromToml(MULTI_SEP_TOML, { deterministic: true });

    expect(ws.files['bruno.json']).toBeDefined();
    expect(JSON.parse(ws.files['bruno.json']!).name).toBe('Global Stellar Anchor');
    expect(ws.files['environments/default.bru']).toContain('base_url: https://anchor.example.com');
    expect(ws.files['sep-24-interactive/sep-24-interactive-deposit-usdc.bru']).toContain(
      'auth:bearer',
    );
    expect(ws.files['sep-24-interactive/sep-24-interactive-deposit-usdc.bru']).toContain(
      'body:json',
    );
    expect(ws.files['sep-10-web-authentication/get-challenge-transaction.bru']).toContain(
      'params:query',
    );

    const outDir = fs.mkdtempSync(path.join(os.tmpdir(), 'bruno-ws-'));
    tempDirs.push(outDir);
    const written = exporter.writeBrunoWorkspace(ws, outDir);
    expect(written.length).toBe(Object.keys(ws.files).length);
    expect(fs.existsSync(path.join(outDir, 'bruno.json'))).toBe(true);
  });
});

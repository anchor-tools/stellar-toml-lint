import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';

const run = promisify(execFile);
const here = dirname(fileURLToPath(import.meta.url));
const CLI = join(here, '..', 'dist', 'cli.js');

let dir: string;
let validPayload: string;
let invalidPayload: string;
let validSchema: string;
let missingSchema: string;
let brokenJson: string;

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

beforeAll(async () => {
  dir = await mkdtemp(join(tmpdir(), 'sep9-cli-'));
  validPayload = join(dir, 'payload.json');
  invalidPayload = join(dir, 'invalid.json');
  validSchema = join(dir, 'schema.json');
  missingSchema = join(dir, 'missing.json');
  brokenJson = join(dir, 'broken.json');
  await writeFile(
    validPayload,
    JSON.stringify({
      family_name: 'Lovelace',
      given_name: 'Ada',
      email_address: 'ada@example.com',
      mobile_number: '+442071838750',
      birth_date: '1815-12-10',
      address_country_code: 'GBR',
      language_code: 'en-GB',
      occupation: 2512,
      photo_id_front: 'base64-image',
      'card.expiration_date': '29-11',
      'card.country_code': 'GB',
    }),
  );
  await writeFile(
    invalidPayload,
    JSON.stringify({
      frist_name: 'Ada',
      mobile_number: '+0123',
      birth_date: '2023-02-29',
      address_country_code: 'US',
      loyalty_tier: 'gold',
    }),
  );
  await writeFile(
    validSchema,
    JSON.stringify({
      fields: {
        first_name: { type: 'string', required: true },
        birth_date: { type: 'date' },
        photo_id_front: { type: 'binary' },
      },
    }),
  );
  await writeFile(missingSchema, JSON.stringify({ fields: { first_name: 'string' } }));
  await writeFile(brokenJson, '{not json');
});

afterAll(async () => {
  await rm(dir, { recursive: true, force: true });
});

describe('verify-sep9', () => {
  it('accepts a valid KYC payload in text format', async () => {
    const r = await cli(['verify-sep9', '--schema', validPayload]);
    expect(r.code).toBe(0);
    expect(r.stderr).toBe('');
    expect(r.stdout).toContain('SEP-9 KYC validation: PASS');
    expect(r.stdout).toContain('No SEP-9 findings.');
  });

  it('reports invalid fields and typo suggestions with exit code 1', async () => {
    const r = await cli(['verify-sep9', '--schema', invalidPayload, '--format', 'json']);
    expect(r.code).toBe(1);
    expect(r.stderr).toBe('');
    const report = JSON.parse(r.stdout) as {
      ok: boolean;
      mode: string;
      findings: { rule: string; suggestion?: string }[];
      suggestions: { suggestion: string }[];
    };
    expect(report.ok).toBe(false);
    expect(report.mode).toBe('payload');
    expect(report.findings.map((finding) => finding.rule)).toEqual(
      expect.arrayContaining([
        'sep9/unknown-field',
        'sep9/invalid-phone-number',
        'sep9/invalid-date',
        'sep9/invalid-country-code',
      ]),
    );
    expect(report.suggestions[0]?.suggestion).toBe('first_name');
  });

  it('enforces --required, --strict-unknown and text output', async () => {
    const missing = await cli([
      'verify-sep9',
      '--schema',
      missingSchema,
      '--required',
      'first_name,birth_date',
    ]);
    expect(missing.code).toBe(1);
    expect(missing.stdout).toContain('Missing required fields: birth_date');

    const strict = await cli([
      'verify-sep9',
      '--schema',
      invalidPayload,
      '--strict-unknown',
      '--json',
    ]);
    expect(strict.code).toBe(1);
    const report = JSON.parse(strict.stdout) as { findings: { rule: string }[] };
    expect(report.findings.map((finding) => finding.rule)).toContain('sep9/custom-field');
  });

  it('validates anchor field declarations', async () => {
    const r = await cli(['verify-sep9', '--schema', validSchema]);
    expect(r.code).toBe(0);
    expect(r.stdout).toContain('schema');
    expect(r.stdout).toContain('Fields: first_name, birth_date, photo_id_front');
  });

  it('exports JSON Schema Draft 2020-12 subsets', async () => {
    const r = await cli([
      'verify-sep9',
      '--export-schema',
      '--fields',
      'first_name,birth_date,occupation',
      '--required',
      'first_name',
      '--additional-properties',
      'false',
    ]);
    expect(r.code).toBe(0);
    expect(r.stderr).toBe('');
    const schema = JSON.parse(r.stdout) as {
      $schema: string;
      required: string[];
      additionalProperties: boolean;
      properties: Record<string, unknown>;
    };
    expect(schema.$schema).toBe('https://json-schema.org/draft/2020-12/schema');
    expect(schema.required).toEqual(['first_name']);
    expect(schema.additionalProperties).toBe(false);
    expect(Object.keys(schema.properties)).toEqual(['first_name', 'birth_date', 'occupation']);
  });

  it('returns usage and parse errors with exit code 2', async () => {
    expect((await cli(['verify-sep9'])).code).toBe(2);
    expect((await cli(['verify-sep9', '--schema', brokenJson])).code).toBe(2);
    expect((await cli(['verify-sep9', '--schema', validPayload, '--format', 'yaml'])).code).toBe(2);
    expect(
      (await cli(['verify-sep9', '--export-schema', '--additional-properties', 'maybe'])).code,
    ).toBe(2);
    expect((await cli(['verify-sep9', '--unknown'])).code).toBe(2);
    expect((await cli(['verify-sep9', '--schema', join(dir, 'absent.json')])).code).toBe(2);
  });
});

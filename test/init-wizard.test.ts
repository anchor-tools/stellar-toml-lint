import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { mkdtemp, rm, writeFile, readFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { PassThrough } from 'node:stream';
import { lint } from '../src/lint.js';
import {
  TomlInitWizard,
  WIZARD_PROFILES,
  DEFAULT_PUBLIC_KEY,
  DEFAULT_ISSUER_KEY,
  DEFAULT_VALIDATOR_KEY,
  DEFAULT_CONTRACT_ID,
  validateHttpsUrl,
  validatePublicKey,
  validateContractId,
  validateEmail,
  validateHostPort,
  validateNonEmpty,
} from '../src/init/wizard.js';

describe('TomlInitWizard', () => {
  let tempDir: string;

  beforeEach(async () => {
    tempDir = await mkdtemp(join(tmpdir(), 'init-wizard-test-'));
  });

  afterEach(async () => {
    await rm(tempDir, { recursive: true, force: true });
  });

  it('validates individual fields accurately', () => {
    expect(validateHttpsUrl('https://example.com')).toBeUndefined();
    expect(validateHttpsUrl('http://example.com')).toMatch(/https:\/\//);
    expect(validateHttpsUrl('not-a-url')).toMatch(/valid https:\/\//);

    expect(validatePublicKey(DEFAULT_PUBLIC_KEY)).toBeUndefined();
    expect(validatePublicKey('G_INVALID')).toMatch(/valid Stellar Ed25519/);

    expect(validateContractId(DEFAULT_CONTRACT_ID)).toBeUndefined();
    expect(validateContractId('C_INVALID')).toMatch(/valid Soroban contract/);

    expect(validateEmail('ops@example.com')).toBeUndefined();
    expect(validateEmail('bad-email')).toMatch(/valid email/);

    expect(validateHostPort('core.example.com:11625')).toBeUndefined();
    expect(validateHostPort('core.example.com')).toMatch(/host:port/);
    expect(validateHostPort('core.example.com:99999')).toMatch(/between 1 and 65535/);

    expect(validateNonEmpty('ok')).toBeUndefined();
    expect(validateNonEmpty('   ')).toMatch(/cannot be empty/);
  });

  it.each(WIZARD_PROFILES)(
    'generates a strict-valid stellar.toml with 0 errors and 0 warnings for profile %s',
    async (profile) => {
      const wizard = new TomlInitWizard();
      const outPath = join(tempDir, `${profile}.toml`);
      const res = await wizard.run({
        profile,
        nonInteractive: true,
        outputPath: outPath,
      });

      expect(res.written).toBe(true);
      expect(res.profile).toBe(profile);

      const content = await readFile(outPath, 'utf8');
      expect(content).toContain('VERSION = "2.7.0"');

      const lintResult = lint(content, { strict: true });
      expect(lintResult.diagnostics).toEqual([]);
      expect(lintResult.ok).toBe(true);
    },
  );

  it('loads answers from JSON file and prevents accidental overwrite unless --force is set', async () => {
    const answersPath = join(tempDir, 'answers.json');
    await writeFile(
      answersPath,
      JSON.stringify({
        profile: 'anchor-sep24',
        orgName: 'Acme Anchor',
        orgUrl: 'https://acme.example.com',
      }),
      'utf8',
    );
    const outPath = join(tempDir, 'stellar.toml');
    const wizard = new TomlInitWizard();

    await wizard.run({
      nonInteractive: true,
      answersFile: answersPath,
      outputPath: outPath,
    });

    await expect(
      wizard.run({
        nonInteractive: true,
        answersFile: answersPath,
        outputPath: outPath,
        force: false,
      }),
    ).rejects.toThrow(/Refusing to overwrite/);

    const forced = await wizard.run({
      nonInteractive: true,
      answersFile: answersPath,
      outputPath: outPath,
      force: true,
    });
    expect(forced.written).toBe(true);
    expect(forced.toml).toContain('ORG_NAME = "Acme Anchor"');
  });

  it('rejects unknown profiles and invalid non-interactive answers', async () => {
    const wizard = new TomlInitWizard();
    await expect(
      wizard.run({
        nonInteractive: true,
        profile: 'unknown-profile' as never,
      }),
    ).rejects.toThrow(/Unknown profile/);

    await expect(
      wizard.run({
        nonInteractive: true,
        profile: 'anchor-sep24',
        answers: { orgUrl: 'http://insecure.example.com' },
      }),
    ).rejects.toThrow(/Invalid value for "orgUrl"/);
  });

  it('retries invalid TTY inputs interactively via mocked streams for all profile branches', async () => {
    const runInteractive = async (lines: string[]) => {
      const input = new PassThrough();
      const output = new PassThrough();
      let captured = '';
      let idx = 0;
      output.on('data', (chunk) => {
        const text = chunk.toString();
        captured += text;
        if (text.includes(']: ') && idx < lines.length) {
          const next = lines[idx++]!;
          setImmediate(() => input.write(`${next}\n`));
        }
      });

      const wizard = new TomlInitWizard();
      const res = await wizard.run({ input, output });
      input.end();
      return { res, captured };
    };

    // 1. anchor-sep24 with invalid profile retry, invalid URL retry, invalid Strkey retry
    const sep24 = await runInteractive([
      'bogus-profile',
      'anchor-sep24',
      'My Anchor',
      'http://bad.example.com',
      'https://myanchor.example.com',
      'Desc',
      'not-an-email',
      'info@myanchor.example.com',
      'support@myanchor.example.com',
      'Alice',
      'alice@myanchor.example.com',
      'https://api.myanchor.example.com',
      'GBADKEY',
      DEFAULT_PUBLIC_KEY,
      'USDX',
      DEFAULT_ISSUER_KEY,
    ]);
    expect(sep24.captured).toContain('Invalid input:');
    expect(lint(sep24.res.toml, { strict: true }).ok).toBe(true);

    // 2. validator profile interactive
    const val = await runInteractive([
      'validator',
      '',
      '',
      '',
      '',
      '',
      '',
      '',
      'my-val',
      'core.myval.example.com:11625',
      DEFAULT_VALIDATOR_KEY,
      'https://history.myval.example.com/archive/',
    ]);
    expect(lint(val.res.toml, { strict: true }).ok).toBe(true);

    // 3. soroban-issuer profile interactive
    const soroban = await runInteractive([
      'soroban-issuer',
      '',
      '',
      '',
      '',
      '',
      '',
      '',
      'TKN',
      DEFAULT_CONTRACT_ID,
    ]);
    expect(lint(soroban.res.toml, { strict: true }).ok).toBe(true);
  });
});

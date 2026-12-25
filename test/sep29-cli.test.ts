import { describe, expect, it } from 'vitest';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';

const run = promisify(execFile);
const here = dirname(fileURLToPath(import.meta.url));
const CLI = join(here, '..', 'dist', 'cli.js');
const FIXTURES = join(here, 'fixtures', 'sep29');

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

// These exercise the built artifact, so they depend on `npm run build`.
describe('verify-sep29 (offline, --mock-fixtures)', () => {
  it('exits 0 for a domain whose account sets config.memo_required to "1"', async () => {
    const r = await cli(['verify-sep29', '--domain', 'good.example', '--mock-fixtures', FIXTURES]);
    expect(r.stderr).toBe('');
    expect(r.code).toBe(0);
    expect(r.stdout).toContain('memo required (MQ==)');
  });

  it('exits 1 and explains the fix for a "true" value on a withdrawal account', async () => {
    const r = await cli([
      'verify-sep29',
      '--domain',
      'bad.example',
      '--mock-fixtures',
      FIXTURES,
      '--format',
      'json',
    ]);
    expect(r.code).toBe(1);
    const report = JSON.parse(r.stdout) as {
      ok: boolean;
      diagnostics: { rule: string; suggestion: string }[];
    };
    expect(report.ok).toBe(false);
    expect(report.diagnostics.map((d) => d.rule)).toEqual([
      'sep29/memo-required-malformed',
      'sep29/withdraw-account-unflagged',
    ]);
    expect(report.diagnostics[0]?.suggestion).toContain('Operation.manageData');
  });

  it.each([
    ['no --domain', ['verify-sep29']],
    ['an unknown format', ['verify-sep29', '--domain', 'x', '--format', 'xml']],
    ['an unknown option', ['verify-sep29', '--bogus']],
  ])('exits 2 on %s', async (_name, args) => {
    expect((await cli(args)).code).toBe(2);
  });

  it('exits 2 when the stellar.toml cannot be fetched', async () => {
    const r = await cli([
      'verify-sep29',
      '--domain',
      'missing.example',
      '--mock-fixtures',
      FIXTURES,
    ]);
    expect(r.code).toBe(2);
    expect(r.stderr).toContain('missing.example');
  });
});

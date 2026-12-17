import { describe, expect, it } from 'vitest';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';

const run = promisify(execFile);
const here = dirname(fileURLToPath(import.meta.url));
const CLI = join(here, '..', 'dist', 'cli.js');
const fixture = (name: string): string => join(here, 'fixtures', name);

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

describe('cli syslog and journald formats', () => {
  it('emits RFC 5424 syslog lines for findings and nothing for clean files', async () => {
    const broken = await cli([fixture('broken.toml'), '--format', 'syslog']);
    expect(broken.code).toBe(1);
    const lines = broken.stdout.trimEnd().split('\n');
    expect(lines.length).toBeGreaterThan(0);
    for (const line of lines) {
      expect(line).toMatch(
        /^<\d{1,3}>1 \S+ \S+ stellar-toml-lint \S+ \S+ (?:\[stellar@32473 .*\]|-)(?: .*)?$/,
      );
      expect(line).not.toMatch(/[\r\u2028\u2029]/);
    }
    expect(lines.some((line) => line.includes('rule="network/passphrase"'))).toBe(true);

    const clean = await cli([fixture('valid.toml'), '--format', 'syslog']);
    expect(clean.code).toBe(0);
    expect(clean.stdout).toBe('');
  });

  it('emits systemd-journald JSON lines with the required fields', async () => {
    const broken = await cli([fixture('broken.toml'), '--format', 'journald']);
    expect(broken.code).toBe(1);
    const lines = broken.stdout.trimEnd().split('\n');
    expect(lines.length).toBeGreaterThan(0);
    const records = lines.map((line) => JSON.parse(line) as Record<string, string>);
    for (const record of records) {
      expect(Object.keys(record).sort()).toEqual([
        'CODE_FILE',
        'MESSAGE',
        'PRIORITY',
        'STELLAR_DOMAIN',
        'STELLAR_RULE_ID',
        'SYSLOG_IDENTIFIER',
      ]);
      expect(record.CODE_FILE).toBe(fixture('broken.toml'));
      expect(record.SYSLOG_IDENTIFIER).toBe('stellar-toml-lint');
      expect(record.STELLAR_DOMAIN).toBe('-');
      expect(['3', '4', '6']).toContain(record.PRIORITY);
      expect(record.MESSAGE).not.toMatch(/[\r\n]/);
    }
    expect(records.some((record) => record.STELLAR_RULE_ID === 'network/passphrase')).toBe(true);

    const clean = await cli([fixture('valid.toml'), '--format', 'journald']);
    expect(clean.code).toBe(0);
    expect(clean.stdout).toBe('');
  });

  it('documents and validates the new format names', async () => {
    const invalid = await cli([fixture('broken.toml'), '--format', 'bogus']);
    expect(invalid.code).toBe(2);
    expect(invalid.stderr).toContain('Unknown format "bogus"');
    expect(invalid.stderr).toContain('syslog');
    expect(invalid.stderr).toContain('journald');

    const help = await cli(['--help']);
    expect(help.code).toBe(0);
    expect(help.stdout).toContain('syslog (RFC 5424)');
    expect(help.stdout).toContain('journald (JSON lines for systemd)');
  });
});

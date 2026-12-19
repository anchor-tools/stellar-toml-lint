import { describe, expect, it } from 'vitest';
import { execFile, spawn } from 'node:child_process';
import { promisify } from 'node:util';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';
import { copyFileSync, mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { parseUnixErrorformat } from '../src/editor/classicEditorAdapter.js';
import { RULE_DOCS } from '../src/cli/ruleExplainer.js';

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

function cliWithInput(
  args: string[],
  input: string,
): Promise<{ code: number; stdout: string; stderr: string }> {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [CLI, ...args], {
      env: { ...process.env, NO_COLOR: '1' },
    });
    let stdout = '';
    let stderr = '';
    child.stdout.on('data', (chunk: Buffer) => {
      stdout += chunk.toString();
    });
    child.stderr.on('data', (chunk: Buffer) => {
      stderr += chunk.toString();
    });
    child.on('error', reject);
    child.on('close', (code) => {
      resolve({ code: code ?? 1, stdout, stderr });
    });
    child.stdin.end(input);
  });
}

function tempToml(): { dir: string; file: string; cleanup: () => void } {
  const dir = mkdtempSync(join(tmpdir(), 'stellar-toml-lint-cli-'));
  const file = join(dir, 'stellar.toml');
  copyFileSync(fixture('broken.toml'), file);
  return {
    dir,
    file,
    cleanup: () => {
      rmSync(dir, { recursive: true, force: true });
    },
  };
}

describe('cli rule documentation', () => {
  it('explains a rule as an ANSI-friendly card, JSON, and Markdown', async () => {
    const card = await cli(['--explain', 'general/version']);
    expect(card.code).toBe(0);
    expect(card.stdout).toContain('general/version');
    expect(card.stdout).toContain('Why it matters');
    expect(card.stdout).toContain('Invalid example');
    expect(card.stdout).toContain('Valid example');
    expect(card.stdout).toContain('SEP-1 General Information');
    expect(card.stdout).not.toContain('\u001b[');

    const json = await cli(['--explain', 'currencies/issuance-exclusive', '--format', 'json']);
    expect(json.code).toBe(0);
    const doc = JSON.parse(json.stdout) as Record<string, unknown>;
    expect(doc.id).toBe('currencies/issuance-exclusive');
    expect(doc).toMatchObject({
      defaultSeverity: RULE_DOCS['currencies/issuance-exclusive']?.severity,
      autofixable: RULE_DOCS['currencies/issuance-exclusive']?.fixable,
      specSection: RULE_DOCS['currencies/issuance-exclusive']?.specSection,
      category: 'currencies',
    });
    expect(Array.isArray(doc.presets)).toBe(true);
    expect(typeof doc.rationale).toBe('string');

    const markdown = await cli(['--explain', 'general/version', '--format', 'markdown']);
    expect(markdown.code).toBe(0);
    expect(markdown.stdout).toContain('# `general/version`');
    expect(markdown.stdout).toContain('## Why it matters');
    expect(markdown.stdout).toContain('```toml');
  });

  it('suggests near matches and rejects unsupported/empty rule explanation input', async () => {
    const typo = await cli(['--explain', 'general/versionz']);
    expect(typo.code).toBe(2);
    expect(typo.stderr).toContain('Did you mean');
    expect(typo.stderr).toContain('general/version');

    const empty = await cli(['--explain', '']);
    expect(empty.code).toBe(2);
    expect(empty.stderr).toContain('Unknown rule id ""');
    expect(empty.stderr).not.toContain('Did you mean');

    const unsupported = await cli(['--explain', 'general/version', '--format', 'sarif']);
    expect(unsupported.code).toBe(2);
    expect(unsupported.stderr).toContain('--explain supports --format text, json, or markdown');
  });

  it('lists rules with category and fixable-only filters and structured formats', async () => {
    const all = await cli(['--list-rules']);
    expect(all.code).toBe(0);
    expect(all.stdout).toMatch(/^\d+ rules/);
    expect(all.stdout).toContain('general/version');

    const currencies = await cli(['--list-rules', '--category', 'currencies']);
    expect(currencies.code).toBe(0);
    expect(currencies.stdout).toContain('currencies/issuance-exclusive');
    expect(currencies.stdout).not.toContain('general/version');

    const fixable = await cli(['--list-rules', '--fixable-only']);
    expect(fixable.code).toBe(0);
    expect(fixable.stdout).toContain('documentation/phone-e164');
    expect(fixable.stdout).not.toContain('general/version');
    expect(fixable.stdout).not.toMatch(/general\/version\s/);

    const json = await cli(['--list-rules', '--category', 'currencies', '--format', 'json']);
    expect(json.code).toBe(0);
    const docs = JSON.parse(json.stdout) as { id: string; category: string }[];
    expect(docs.length).toBeGreaterThan(0);
    expect(docs.every((doc) => doc.category === 'currencies')).toBe(true);

    const markdown = await cli([
      '--list-rules',
      '--category',
      'currencies',
      '--format',
      'markdown',
    ]);
    expect(markdown.code).toBe(0);
    expect(markdown.stdout).toContain('- `currencies/issuance-exclusive`');

    const unknownCategory = await cli(['--list-rules', '--category', 'not-a-category']);
    expect(unknownCategory.code).toBe(2);
    expect(unknownCategory.stderr).toContain('Unknown rule category');

    const unsupported = await cli(['--list-rules', '--format', 'unix']);
    expect(unsupported.code).toBe(2);
    expect(unsupported.stderr).toContain('--list-rules supports --format text, json, or markdown');
  });
});

describe('cli unix errorformat and table-json formats', () => {
  it('emits Vim/Emacs-parseable records for findings and nothing for clean files', async () => {
    const broken = await cli([fixture('broken.toml'), '--format', 'unix']);
    expect(broken.code).toBe(1);
    const lines = broken.stdout.trimEnd().split('\n');
    expect(lines.length).toBeGreaterThan(0);
    for (const line of lines) {
      expect(line).toMatch(/^.+:\d+:\d+: (error|warning|info) \[[^\]]+\]: [^\r\n]*$/);
    }
    const records = parseUnixErrorformat(broken.stdout);
    expect(records.length).toBe(lines.length);
    expect(records.some((record) => record.ruleId === 'network/passphrase')).toBe(true);
    expect(records.every((record) => record.file === fixture('broken.toml'))).toBe(true);

    const clean = await cli([fixture('valid.toml'), '--format', 'unix']);
    expect(clean.code).toBe(0);
    expect(clean.stdout).toBe('');
  });

  it('emits compact flat-record JSON for structured shell pipelines', async () => {
    const result = await cli([fixture('broken.toml'), '--format', 'table-json']);
    expect(result.code).toBe(1);
    expect(result.stdout.endsWith('\n')).toBe(true);
    expect(result.stdout.trimEnd().split('\n')).toHaveLength(1);
    const records = JSON.parse(result.stdout) as Record<string, unknown>[];
    expect(records.length).toBeGreaterThan(0);
    for (const record of records) {
      expect(record.file).toBe(fixture('broken.toml'));
      expect(record).toHaveProperty('line');
      expect(record).toHaveProperty('column');
      expect(record).toHaveProperty('severity');
      expect(record).toHaveProperty('rule');
      expect(record).toHaveProperty('category');
      expect(record).toHaveProperty('message');
      expect(record).toHaveProperty('path');
      expect(record).toHaveProperty('suggestion');
      expect(record).toHaveProperty('helpUri');
      expect(record).toHaveProperty('fixable');
    }
  });
});

describe('cli autofix modes', () => {
  it('applies mechanical fixes in place with --fix and reports remaining findings', async () => {
    const temp = tempToml();
    try {
      const before = readFileSync(temp.file, 'utf8');
      const result = await cli([temp.file, '--fix', '--format', 'json']);
      expect(result.code).toBe(1);
      const report = JSON.parse(result.stdout) as {
        diagnostics: { rule: string }[];
      };
      expect(
        report.diagnostics.some((diagnostic) => diagnostic.rule === 'network/passphrase'),
      ).toBe(false);
      const after = readFileSync(temp.file, 'utf8');
      expect(after).not.toBe(before);
      expect(after).toContain(
        'NETWORK_PASSPHRASE="Public Global Stellar Network ; September 2015"',
      );
    } finally {
      temp.cleanup();
    }
  });

  it('fails safely without touching disk when --fix-interactive has no TTY', async () => {
    const temp = tempToml();
    try {
      const before = readFileSync(temp.file, 'utf8');
      const result = await cli([temp.file, '--fix-interactive']);
      expect(result.code).toBe(2);
      expect(result.stderr).toContain('interactive terminal');
      expect(readFileSync(temp.file, 'utf8')).toBe(before);
    } finally {
      temp.cleanup();
    }
  });

  it('rejects mutually exclusive fix flags and stdin fixes', async () => {
    const both = await cli(['--fix', '--fix-interactive']);
    expect(both.code).toBe(2);
    expect(both.stderr).toContain('Use either --fix or --fix-interactive');

    const stdin = await cliWithInput(['-', '--fix'], '');
    expect(stdin.code).toBe(2);
    expect(stdin.stderr).toContain('need a file path');
  });
});

describe('cli modern shell completion flags', () => {
  it('serves PowerShell, Nushell, and Elvish completion scripts and rejects unknown shells', async () => {
    const powershell = await cli(['--completion', 'powershell']);
    expect(powershell.code).toBe(0);
    expect(powershell.stdout).toContain('Register-ArgumentCompleter -Native');
    expect(powershell.stdout).toContain('--explain');
    expect(powershell.stdout).toContain('currencies/issuance-exclusive');
    expect(powershell.stdout).toContain('anchor-sep24');

    const nushell = await cli(['--completion', 'nushell']);
    expect(nushell.code).toBe(0);
    expect(nushell.stdout).toContain('extern "stellar-toml-lint"');
    expect(nushell.stdout).toContain('--format');
    expect(nushell.stdout).toContain('currencies/issuance-exclusive');
    expect(nushell.stdout).toContain('anchor-sep24');

    const elvish = await cli(['--completion', 'elvish']);
    expect(elvish.code).toBe(0);
    expect(elvish.stdout).toContain('set edit:completion:arg-completer[stellar-toml-lint]');
    expect(elvish.stdout).toContain('--format');
    expect(elvish.stdout).toContain('currencies/issuance-exclusive');
    expect(elvish.stdout).toContain('anchor-sep24');

    const unknown = await cli(['--completion', 'tcsh']);
    expect(unknown.code).toBe(2);
    expect(unknown.stderr).toContain('powershell');
    expect(unknown.stderr).toContain('nushell');
    expect(unknown.stderr).toContain('elvish');
  });

  it('documents the new flags in --help', async () => {
    const help = await cli(['--help']);
    expect(help.code).toBe(0);
    expect(help.stdout).toContain('--explain <rule-id>');
    expect(help.stdout).toContain('--list-rules');
    expect(help.stdout).toContain('--category <cat>');
    expect(help.stdout).toContain('--fixable-only');
    expect(help.stdout).toContain('--fix-interactive');
    expect(help.stdout).toContain('unix');
    expect(help.stdout).toContain('table-json');
  });
});

import { describe, expect, it } from 'vitest';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';
import { lint } from '../src/lint.js';
import type { LintResult } from '../src/types.js';
import {
  describeLocation,
  formatAccessible,
  formatAccessibleBrief,
  formatAccessibleColored,
  formatAccessibleSummary,
  hasDecorativeGlyphs,
} from '../src/reporters/accessible.js';

const run = promisify(execFile);
const here = dirname(fileURLToPath(import.meta.url));
const CLI = join(here, '..', 'dist', 'cli.js');
const fixture = (name: string): string => join(here, 'fixtures', name);

// Any box-drawing character, arrow, block glyph, or emoji.
const DECORATIVE =
  /[\u2500-\u257f\u2580-\u259f\u2b00-\u2b2f\u2b1b\u2b1c\u2190-\u21ff\u2600-\u27bf\u{1f000}-\u{1faff}\u{1f1e6}-\u{1f1ff}]/u;

const CLEAN = readFileSync(join(here, 'fixtures', 'valid.toml'), 'utf8');
const BROKEN = readFileSync(join(here, 'fixtures', 'broken.toml'), 'utf8');
const base = lint(CLEAN);

/** A result with one error, for the singular-count checks. */
function oneError(): LintResult {
  const broken = lint('VERSION = "1.2.3"\nSIGNING_KEY = "nope"\n');
  const all = lint(BROKEN);
  const firstError = all.diagnostics.find((d) => d.severity === 'error') ?? broken.diagnostics[0]!;
  return {
    ...base,
    diagnostics: [{ ...firstError, position: { line: 2, column: 1 } }],
    counts: { error: 1, warning: 0, info: 0 },
    ok: false,
  };
}

/** A result with one error and one warning, built explicitly. */
function failing(): LintResult {
  const all = lint(BROKEN);
  const firstError = all.diagnostics.find((d) => d.severity === 'error') ?? all.diagnostics[0]!;
  return {
    ...base,
    diagnostics: [{ ...firstError }],
    counts: { error: 1, warning: 0, info: 0 },
    ok: false,
  };
}

function clean(): LintResult {
  return { ...base, diagnostics: [], counts: { error: 0, warning: 0, info: 0 }, ok: true };
}

/** Runs the built CLI with a controlled environment. */
async function cli(args: string[], env: Record<string, string> = {}) {
  const merged: NodeJS.ProcessEnv = { ...process.env, NO_COLOR: '1' };
  delete merged.ACCESSIBLE;
  Object.assign(merged, env);
  try {
    const { stdout, stderr } = await run('node', [CLI, ...args], { env: merged });
    return { code: 0, stdout, stderr };
  } catch (error) {
    const e = error as { code?: number; stdout?: string; stderr?: string };
    return { code: e.code ?? 1, stdout: e.stdout ?? '', stderr: e.stderr ?? '' };
  }
}

describe('hasDecorativeGlyphs', () => {
  it('detects box-drawing, arrows and emoji', () => {
    expect(hasDecorativeGlyphs('a \u2500 b')).toBe(true);
    expect(hasDecorativeGlyphs('line 12 \u250c\u2500\u2510')).toBe(true);
    expect(hasDecorativeGlyphs('a \u2192 b')).toBe(true);
    expect(hasDecorativeGlyphs('\u2714 done')).toBe(true);
    expect(hasDecorativeGlyphs('plain text, fine')).toBe(false);
  });
});

describe('formatAccessible', () => {
  it('states the file, location, severity and message in one sentence', () => {
    const output = formatAccessible(clean(), 'stellar.toml');
    expect(output).toBe('stellar.toml has no SEP-1 issues.\n');

    const single = oneError();
    const text = formatAccessible(single, 'stellar.toml');
    expect(text).toContain('stellar.toml: 1 problem found.');
    expect(text).toContain('line 2, column 1');
    expect(text).toContain('Error');
    expect(text).toContain('Suggestion:');
    expect(text).toContain('Summary: 1 error, 0 warnings, 0 infos.');
  });

  it('has no decorative codepoints', () => {
    const broken = failing();
    const outputs = [
      formatAccessible(broken, 'stellar.toml'),
      formatAccessibleBrief(broken, 'stellar.toml'),
      formatAccessibleColored(broken, 'stellar.toml', false),
      formatAccessibleSummary([
        { name: 'a.toml', result: broken },
        { name: 'b.toml', result: clean() },
      ]),
    ];
    for (const output of outputs) {
      expect(output).not.toMatch(DECORATIVE);
      expect(hasDecorativeGlyphs(output)).toBe(false);
    }
  });

  it('labels every severity with a text word', () => {
    const output = formatAccessible(lint(BROKEN), 'stellar.toml');
    expect(output).toContain('Error');
    expect(output).toContain('Warning');
    expect(output).toContain('Info');
  });

  it('uses singular and plural forms correctly', () => {
    expect(formatAccessible(oneError(), 'stellar.toml')).toContain('1 problem found.');
    const summary = formatAccessibleSummary([
      { name: 'a', result: failing() },
      { name: 'b', result: clean() },
    ]);
    expect(summary).toContain('1 error, 0 warnings, 0 infos');
    expect(formatAccessibleSummary([{ name: 'a', result: clean() }])).toContain(
      '1 file checked, 1 passed, 0 failed',
    );
  });

  it('keeps the total at the top and the summary at the bottom', () => {
    const lines = formatAccessible(oneError(), 'stellar.toml').trimEnd().split('\n');
    expect(lines[0]).toContain('1 problem found.');
    expect(lines.at(-2)).toContain('Summary: 1 error, 0 warnings, 0 infos.');
    expect(lines.at(-1) ?? '').toContain('Result: the file does not pass; 1 error must be fixed.');
  });

  it('says a clean file has no issues without inventing findings', () => {
    const output = formatAccessible(clean(), 'stellar.toml');
    expect(output.trim()).toBe('stellar.toml has no SEP-1 issues.');
  });

  it('names a setting when a finding has no line position', () => {
    const sample = lint(BROKEN).diagnostics[0]!;
    expect(describeLocation({ ...sample, position: undefined, path: '["ORG_NAME"]' })).toBe(
      'the ORG_NAME setting',
    );
    expect(describeLocation({ ...sample, position: undefined, path: undefined })).toBe(
      'an unknown location',
    );
  });
});

describe('formatAccessibleSummary', () => {
  it('prints one line per file and repeats the totals at the end', () => {
    const entries = [
      { name: 'a.toml', result: failing() },
      { name: 'b.toml', result: clean() },
    ];
    const lines = formatAccessibleSummary(entries).trimEnd().split('\n');
    expect(lines).toHaveLength(4);
    expect(lines[0]).toContain('2 files checked, 1 passed, 1 failed');
    expect(lines[1]).toContain('a.toml: FAIL');
    expect(lines[2]).toContain('b.toml: PASS');
    expect(lines.at(-1) ?? '').toContain('Totals: 1 error, 0 warnings, 0 infos.');
  });

  it('keeps the opening and closing totals identical', () => {
    const entries = [
      { name: 'a.toml', result: failing() },
      { name: 'b.toml', result: clean() },
    ];
    const output = formatAccessibleSummary(entries);
    const opening = output.split('\n')[0] as string;
    const closing = output.trimEnd().split('\n').at(-1) as string;
    expect(opening).toContain('1 error');
    expect(closing).toContain('Totals: 1 error');
    expect(closing).not.toContain('checked,');
  });
});

describe('formatAccessibleColored', () => {
  it('adds ANSI colour only when asked, and words severity always', () => {
    const broken = failing();
    const plain = formatAccessibleColored(broken, 'stellar.toml', false);
    const painted = formatAccessibleColored(broken, 'stellar.toml', true);
    expect(painted).toContain('\u001b[');
    // eslint-disable-next-line no-control-regex
    expect(painted.replace(/\u001b\[[0-9;]*m/g, '')).toBe(plain);
    expect(plain).not.toMatch(DECORATIVE);
  });

  it('reports a clean file in plain colour-free prose', () => {
    expect(formatAccessibleColored(clean(), 'stellar.toml', true)).toContain(
      'stellar.toml has no SEP-1 issues.',
    );
  });
});

describe('cli --accessible', () => {
  it('prints clean prose for one file and exits 1 on errors', async () => {
    const { code, stdout, stderr } = await cli([fixture('broken.toml'), '--accessible']);
    expect(code).toBe(1);
    expect(stderr).toBe('');
    expect(stdout).toContain('Finding 1');
    expect(stdout).not.toMatch(DECORATIVE);
    expect(stdout).toContain('Summary:');
    expect(stdout.trimEnd().split('\n').at(-1)).toContain('Result: the file does not pass');
  });

  it('prints the accessible summary for a multi-file run', async () => {
    const { code, stdout } = await cli([fixture('tenants/*/stellar.toml'), '--accessible']);
    expect(code).toBe(0);
    expect(stdout).toContain('2 files checked, 2 passed, 0 failed.');
    expect(stdout).toContain('Totals: 0 errors, 0 warnings, 0 infos.');
    const lines = stdout.trimEnd().split('\n');
    // Two per-file lines, then the summary block: opening line, two file lines, totals.
    expect(lines).toHaveLength(6);
    expect(lines[2]).toContain('Summary: 2 files checked');
    expect(lines.at(-1) ?? '').toContain('Totals:');
    expect(stdout).not.toMatch(DECORATIVE);
  });

  it('honours ACCESSIBLE=1 without the flag', async () => {
    const flagged = await cli([fixture('broken.toml')], { ACCESSIBLE: '1' });
    const plain = await cli([fixture('broken.toml')], { ACCESSIBLE: '0' });
    expect(flagged.stdout).not.toMatch(DECORATIVE);
    expect(flagged.stdout).toContain('Finding 1');
    // Without the flag the default text reporter is used, which keeps boxes.
    expect(plain.stdout).not.toContain('Finding 1');
  });

  it('leaves machine-readable formats untouched', async () => {
    const single = await cli([fixture('broken.toml'), '--accessible', '-f', 'json']);
    expect(JSON.parse(single.stdout)).toHaveProperty('diagnostics');
    const multi = await cli([fixture('tenants/*/stellar.toml'), '--accessible', '-f', 'json']);
    expect(multi.stdout).not.toContain('Totals:');
    const docs = multi.stdout
      .trim()
      .split(/\n(?=\{)/)
      .map((chunk) => JSON.parse(chunk));
    expect(docs).toHaveLength(2);
    expect(docs[0]).toHaveProperty('diagnostics');
  });

  it('is unaffected by NO_COLOR', async () => {
    const { stdout } = await cli([fixture('broken.toml'), '--accessible'], {
      NO_COLOR: '1',
      FORCE_COLOR: '1',
    });
    expect(stdout).not.toContain('\u001b[');
    expect(stdout).toContain('Error');
  });

  it('prints the new flags in --help and completions', async () => {
    const help = await cli(['--help']);
    expect(help.stdout).toContain('--accessible');
    const bash = await cli(['--completion', 'bash']);
    expect(bash.stdout).toContain('--accessible');
  });

  it('keeps suggestion and spec lines out of --accessible-brief', async () => {
    const brief = await cli([fixture('broken.toml'), '--accessible-brief']);
    expect(brief.stdout).not.toContain('Suggestion:');
    expect(brief.stdout).not.toContain('More: https://');

    const full = await cli([fixture('broken.toml'), '--accessible']);
    expect(full.stdout).toContain('Suggestion:');
    expect(full.stdout).toContain('More: https://');
  });
});

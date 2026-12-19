import { describe, expect, it } from 'vitest';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';
import { formatTableJson } from '../src/reporters.js';
import { formatUnixErrorformat } from '../src/reporters/unixErrorformat.js';
import {
  EMACS_COMPILATION_PATTERN,
  EMACS_ERROR_PATTERN,
  VIM_ALE_PATTERN,
  VIM_MANIFEST_PATTERN,
  manifestContainsPatterns,
  parseUnixErrorformat,
  parseUnixRecord,
} from '../src/editor/classicEditorAdapter.js';
import type { Diagnostic, LintResult } from '../src/types.js';

const here = dirname(fileURLToPath(import.meta.url));

function result(diagnostics: Diagnostic[]): LintResult {
  return {
    diagnostics,
    ok: diagnostics.every((diagnostic) => diagnostic.severity !== 'error'),
    counts: {
      error: diagnostics.filter((diagnostic) => diagnostic.severity === 'error').length,
      warning: diagnostics.filter((diagnostic) => diagnostic.severity === 'warning').length,
      info: diagnostics.filter((diagnostic) => diagnostic.severity === 'info').length,
    },
  };
}

const baseDiagnostic: Diagnostic = {
  rule: 'general/version',
  severity: 'warning',
  category: 'general',
  message: 'VERSION should be present',
  position: { line: 12, column: 4 },
};

describe('formatUnixErrorformat', () => {
  it('emits nothing for a clean result', () => {
    expect(formatUnixErrorformat(result([]))).toBe('');
  });

  it('emits single-line records for POSIX, Windows, and space-containing paths', () => {
    const diagnostics: Diagnostic[] = [
      { ...baseDiagnostic, severity: 'error', position: { line: 2, column: 7 } },
      {
        rule: 'documentation/org-name',
        severity: 'info',
        category: 'documentation',
        message: 'VERSION should be present',
      },
      {
        ...baseDiagnostic,
        rule: 'network/passphrase',
        message: 'Line one\r\nLine two\u2028Line three\u2029Line four',
      },
    ];

    for (const filename of [
      'stellar.toml',
      '/srv/anchors/prod/stellar.toml',
      'C:\\Users\\Jane Doe\\anchor\\stellar.toml',
      '/tmp/path with spaces/stellar.toml',
    ]) {
      const output = formatUnixErrorformat(result(diagnostics), filename);
      const lines = output.trimEnd().split('\n');
      expect(lines).toHaveLength(3);
      for (const line of lines) {
        expect(line).not.toMatch(/[\r\u2028\u2029]/);
        expect(line.startsWith(`${filename}:`)).toBe(true);
      }
      expect(lines[0]).toBe(`${filename}:2:7: error [general/version]: VERSION should be present`);
      expect(lines[1]).toBe(
        `${filename}:1:1: info [documentation/org-name]: VERSION should be present`,
      );
      expect(lines[2]).toBe(
        `${filename}:12:4: warning [network/passphrase]: Line one Line two Line three Line four`,
      );

      const emacsRecords = parseUnixErrorformat(output, EMACS_ERROR_PATTERN);
      const vimRecords = parseUnixErrorformat(output, VIM_ALE_PATTERN);
      expect(emacsRecords).toHaveLength(3);
      expect(vimRecords).toEqual(emacsRecords);
      expect(emacsRecords[0]).toEqual({
        file: filename,
        line: 2,
        column: 7,
        severity: 'error',
        ruleId: 'general/version',
        message: 'VERSION should be present',
      });
    }
  });

  it('defaults missing or non-positive positions and blank fields safely', () => {
    const output = formatUnixErrorformat(
      result([
        {
          rule: '',
          severity: 'warning',
          category: 'general',
          message: '',
        },
        {
          rule: 'general/version',
          severity: 'warning',
          category: 'general',
          message: 'bad',
          position: { line: 0, column: -3 },
        },
      ]),
      '   \n',
    );
    expect(output).toBe(
      'stellar.toml:1:1: warning [unknown]: Stellar TOML lint finding\n' +
        'stellar.toml:1:1: warning [general/version]: bad\n',
    );
  });

  it('parses records only when they match and rejects unparseable output', () => {
    expect(parseUnixRecord('not a unix record')).toBeUndefined();
    expect(parseUnixRecord('file.toml:1:2: error [rule]: message')).toEqual({
      file: 'file.toml',
      line: 1,
      column: 2,
      severity: 'error',
      ruleId: 'rule',
      message: 'message',
    });
    expect(() => parseUnixErrorformat('file.toml:1:2: error [rule]: message\nnonsense\n')).toThrow(
      /Unparseable unix diagnostic record/,
    );
    expect(() => parseUnixErrorformat('file.toml:1:2: error [rule]: message\n')).not.toThrow();
    expect(EMACS_COMPILATION_PATTERN).toContain('error\\|warning\\|info');
  });
});

describe('classic editor manifests', () => {
  it('contain the exact parser patterns and invocation needed by each editor', () => {
    const vim = readFileSync(
      join(here, '..', 'editors', 'vim', 'ale_linters', 'toml', 'stellar_toml_lint.vim'),
      'utf8',
    );
    const emacs = readFileSync(
      join(here, '..', 'editors', 'emacs', 'flycheck-stellar-toml.el'),
      'utf8',
    );
    expect(vim).toContain(VIM_MANIFEST_PATTERN);
    expect(vim).toContain("'type'");
    expect(vim).toContain('--format unix');
    expect(emacs).toContain('(file-name)');
    expect(emacs).toContain('(id (one-or-more (not "]")))');
    expect(emacs).toContain('flycheck-define-checker');
    expect(emacs).toContain('--format" "unix"');
    expect(manifestContainsPatterns(vim, emacs)).toEqual({ vim: true, emacs: true });
    expect(manifestContainsPatterns('', '')).toEqual({ vim: false, emacs: false });
    expect(manifestContainsPatterns(VIM_MANIFEST_PATTERN, '')).toEqual({
      vim: false,
      emacs: false,
    });
    expect(manifestContainsPatterns(`${VIM_MANIFEST_PATTERN}'type'`, '(file-name)')).toEqual({
      vim: true,
      emacs: false,
    });
  });
});

describe('formatTableJson', () => {
  it('emits a compact flat record array for every diagnostic', () => {
    const diagnostics: Diagnostic[] = [
      {
        ...baseDiagnostic,
        path: 'VERSION',
        suggestion: 'Set VERSION = "2.7.0"',
        helpUri: 'https://example.com/help',
        fix: { value: '2.7.0' },
      },
      {
        rule: 'file/missing',
        severity: 'error',
        category: 'file',
        message: 'File is missing',
      },
    ];
    const output = formatTableJson(result(diagnostics), '/srv/stellar.toml');
    expect(output.endsWith('\n')).toBe(true);
    expect(output.trimEnd()).not.toContain('\n');
    const parsed = JSON.parse(output) as Record<string, unknown>[];
    expect(parsed).toHaveLength(2);
    expect(parsed[0]).toEqual({
      file: '/srv/stellar.toml',
      line: 12,
      column: 4,
      severity: 'warning',
      rule: 'general/version',
      category: 'general',
      message: 'VERSION should be present',
      path: 'VERSION',
      suggestion: 'Set VERSION = "2.7.0"',
      helpUri: 'https://example.com/help',
      fixable: true,
    });
    expect(parsed[1]).toEqual({
      file: '/srv/stellar.toml',
      line: null,
      column: null,
      severity: 'error',
      rule: 'file/missing',
      category: 'file',
      message: 'File is missing',
      path: null,
      suggestion: null,
      helpUri: null,
      fixable: false,
    });
    expect(formatTableJson(result([]))).toBe('[]\n');
  });
});

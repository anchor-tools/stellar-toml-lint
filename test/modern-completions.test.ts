import { describe, expect, it } from 'vitest';
import {
  COMPLETION_SHELLS,
  FLAGS,
  FORMATS,
  RULE_FLAGS,
  generateCompletion,
  isCompletionShell,
} from '../src/completion.js';
import {
  GRAPH_FORMATS,
  MODERN_COMPLETION_SHELLS,
  RULE_CATEGORIES,
  generateElvishCompletion,
  generateNushellCompletion,
  generatePowerShellCompletion,
  validateCompletionScript,
  type ModernCompletionShell,
} from '../src/cli/modernCompletions.js';
import { PRESET_NAMES } from '../src/presets.js';
import { allRules } from '../src/rules/index.js';
import type { Rule } from '../src/types.js';

function customRule(id: string): Rule {
  return {
    id,
    category: 'file',
    severity: 'warning',
    description: 'custom test rule',
    run() {},
  };
}

describe('modern completion generators', () => {
  it('advertises every flag, format, preset, graph, category, and rule id in each shell', () => {
    for (const shell of MODERN_COMPLETION_SHELLS) {
      const script = generateCompletion(shell, allRules);
      expect(script.length).toBeGreaterThan(0);
      expect(validateCompletionScript(shell, script)).toEqual({ valid: true, errors: [] });

      for (const flag of FLAGS) {
        expect(script, `${shell} missing ${flag.long}`).toContain(flag.long);
        if (flag.short) {
          expect(script, `${shell} missing ${flag.short}`).toContain(flag.short);
        }
      }
      for (const format of FORMATS) {
        expect(script, `${shell} missing format ${format}`).toContain(format);
      }
      for (const preset of PRESET_NAMES) {
        expect(script, `${shell} missing preset ${preset}`).toContain(preset);
      }
      for (const graph of GRAPH_FORMATS) {
        expect(script, `${shell} missing graph ${graph}`).toContain(graph);
      }
      for (const category of RULE_CATEGORIES) {
        expect(script, `${shell} missing category ${category}`).toContain(category);
      }
      for (const rule of allRules) {
        expect(script, `${shell} missing rule ${rule.id}`).toContain(rule.id);
      }
    }
  });

  it('includes modern formats in the legacy bash, zsh, and fish scripts', () => {
    for (const shell of ['bash', 'zsh', 'fish'] as const) {
      const script = generateCompletion(shell, allRules);
      expect(script).toContain('unix');
      expect(script).toContain('table-json');
    }
  });

  it('uses the native entry point and typed completion metadata for each shell', () => {
    const powershell = generatePowerShellCompletion(allRules);
    expect(powershell).toContain(
      "Register-ArgumentCompleter -Native -CommandName 'stellar-toml-lint' -ScriptBlock {",
    );
    expect(powershell).toContain('$formats = @(');
    expect(powershell).toContain('$presets = @(');
    expect(powershell).toContain("'--format' = $formats");
    expect(powershell).toContain("'--preset' = $presets");
    expect(powershell).toContain("'--explain'");
    expect(powershell).toContain('$ruleFlags -contains $previous');

    const nushell = generateNushellCompletion(allRules);
    expect(nushell).toContain('extern "stellar-toml-lint" [');
    expect(nushell).toContain('...args: path');
    expect(nushell).toContain('nu-complete stellar-toml-lint rules');
    expect(nushell).toContain('nu-complete stellar-toml-lint formats');
    expect(nushell).toContain('nu-complete stellar-toml-lint presets');
    expect(nushell).toContain('nu-complete stellar-toml-lint shells');
    expect(nushell).toContain('--format(-f): string@"nu-complete stellar-toml-lint formats"');
    expect(nushell).toContain('--explain: string@"nu-complete stellar-toml-lint rules"');
    expect(nushell).toContain('--domain(-d): string');
    expect(nushell).toContain('--strict # ');

    const elvish = generateElvishCompletion(allRules);
    expect(elvish).toContain('set edit:completion:arg-completer[stellar-toml-lint] = {|@words|');
    expect(elvish).toContain("var flags = [ '--domain' '-d' '--format' '-f'");
    expect(elvish).toContain('var formats = [ ');
    expect(elvish).toContain('var presets = [ ');
    expect(elvish).toContain('var rules = [ ');
    expect(elvish).toContain("(eq $prev '--format') { put $formats }");
    expect(elvish).toContain("(eq $prev '--explain') { put $rules }");
  });

  it('escapes quotes and special characters per shell syntax', () => {
    const rules = [customRule(`weird/rule'quote"\\end`)];
    const powershell = generatePowerShellCompletion(rules);
    expect(powershell).toContain("'weird/rule''quote\"\\end'");
    expect(validateCompletionScript('powershell', powershell).valid).toBe(true);

    const nushell = generateNushellCompletion(rules);
    expect(nushell).toContain("'weird/rule''quote\"\\end'");
    expect(validateCompletionScript('nushell', nushell).valid).toBe(true);

    const elvish = generateElvishCompletion(rules);
    expect(elvish).toContain('"weird/rule\'quote\\"\\\\end"');
    expect(validateCompletionScript('elvish', elvish).valid).toBe(true);

    const plain = generateElvishCompletion([customRule('plain/rule')]);
    expect(plain).toContain("'plain/rule'");
  });

  it('lists every modern shell through the completion registry', () => {
    for (const shell of MODERN_COMPLETION_SHELLS) {
      expect(COMPLETION_SHELLS).toContain(shell);
      expect(isCompletionShell(shell)).toBe(true);
    }
    expect(isCompletionShell('powershell')).toBe(true);
    expect(isCompletionShell('nushell')).toBe(true);
    expect(isCompletionShell('elvish')).toBe(true);
    expect(isCompletionShell('unknown')).toBe(false);
    expect(RULE_FLAGS).toEqual(['--off', '--error', '--warn', '--explain']);
  });
});

describe('validateCompletionScript', () => {
  it('accepts structurally balanced scripts with comments and all bracket kinds', () => {
    expect(validateCompletionScript('powershell', 'Register-ArgumentCompleter\n[()] { }')).toEqual({
      valid: true,
      errors: [],
    });
    expect(
      validateCompletionScript(
        'powershell',
        '# "unterminated in a comment {\nRegister-ArgumentCompleter\n# trailing comment',
      ),
    ).toEqual({ valid: true, errors: [] });
    expect(
      validateCompletionScript(
        'powershell',
        "Register-ArgumentCompleter\nvar a = \"a\\\"b\"\nvar b = 'it''s'\nvar c = 'plain'\nvar d = 'a\\b'",
      ),
    ).toEqual({ valid: true, errors: [] });
    expect(
      validateCompletionScript(
        'elvish',
        'set edit:completion:arg-completer[stellar-toml-lint]\nvar a = \'plain\'\nvar b = "a\\"b"',
      ),
    ).toEqual({ valid: true, errors: [] });
  });

  it('reports empty scripts and missing entry points for every shell', () => {
    for (const shell of MODERN_COMPLETION_SHELLS) {
      const result = validateCompletionScript(shell, '   ');
      expect(result.valid).toBe(false);
      expect(result.errors).toContain('completion script is empty');
      expect(result.errors.some((error) => error.startsWith('missing required'))).toBe(true);
      expect(validateCompletionScript(shell, '# only a comment').valid).toBe(false);
    }
  });

  it('reports unbalanced, mismatched, unclosed, and unterminated constructs', () => {
    const strayClose = validateCompletionScript('powershell', 'Register-ArgumentCompleter\n}');
    expect(strayClose.valid).toBe(false);
    expect(strayClose.errors.some((error) => error.startsWith('unbalanced }'))).toBe(true);

    const mismatched = validateCompletionScript('powershell', 'Register-ArgumentCompleter\n[}');
    expect(mismatched.valid).toBe(false);
    expect(mismatched.errors.some((error) => error.startsWith('unbalanced }'))).toBe(true);

    const unclosed = validateCompletionScript('powershell', 'Register-ArgumentCompleter\n{');
    expect(unclosed.valid).toBe(false);
    expect(unclosed.errors).toContain('unclosed { block');

    const unterminated = validateCompletionScript('powershell', 'Register-ArgumentCompleter\n"abc');
    expect(unterminated.valid).toBe(false);
    expect(unterminated.errors).toContain('unterminated " string');

    const unterminatedSingle = validateCompletionScript(
      'elvish',
      "set edit:completion:arg-completer[stellar-toml-lint]\n'abc",
    );
    expect(unterminatedSingle.valid).toBe(false);
    expect(unterminatedSingle.errors).toContain("unterminated ' string");
  });

  it('covers every modern shell entry point in its required marker checks', () => {
    const shells: ModernCompletionShell[] = ['powershell', 'nushell', 'elvish'];
    for (const shell of shells) {
      const result = validateCompletionScript(shell, '# header only');
      expect(result.errors).toHaveLength(1);
      expect(result.errors[0]).toContain(`missing required ${shell} entry point`);
    }
  });
});

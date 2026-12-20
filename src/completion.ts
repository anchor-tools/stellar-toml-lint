/**
 * Native shell completion scripts for the CLI.
 *
 * `--completion <shell>` prints a script to stdout that teaches the named shell
 * how to complete `stellar-toml-lint`'s flags, its output formats, the rule
 * ids accepted by `--off`/`--warn`/`--error`, and the `--preset` bundles. The
 * scripts are generated rather than hand-maintained so those values can never
 * drift from `allRules` and the preset registry:
 *
 * ```console
 * $ stellar-toml-lint --completion bash >> ~/.bashrc
 * $ eval "$(stellar-toml-lint --completion zsh)"
 * $ stellar-toml-lint --completion fish | source
 * $ stellar-toml-lint --completion powershell | Out-String | Invoke-Expression
 * ```
 */
import type { Rule } from './types.js';
import {
  FLAGS,
  RULE_FLAGS,
  generateElvishCompletion,
  generateNushellCompletion,
  generatePowerShellCompletion,
  type ModernCompletionShell,
} from './cli/modernCompletions.js';

/** Shells `--completion` knows how to emit a script for. */
export type CompletionShell = 'bash' | 'zsh' | 'fish' | ModernCompletionShell;

/** Every shell the CLI can generate completions for, in help order. */
export const COMPLETION_SHELLS: readonly CompletionShell[] = [
  'bash',
  'zsh',
  'fish',
  'powershell',
  'nushell',
  'elvish',
];

export { FLAGS, FORMATS, RULE_FLAGS } from './cli/modernCompletions.js';
export type { FlagSpec } from './cli/modernCompletions.js';

/** True when `value` names a shell `--completion` supports. */
export function isCompletionShell(value: string): value is CompletionShell {
  return (COMPLETION_SHELLS as readonly string[]).includes(value);
}

function ruleIds(rules: Rule[]): string[] {
  return rules.map((rule) => rule.id).sort();
}

/** Long flags plus short flags, as a single space-separated word list. */
function flagWords(): string[] {
  const words: string[] = [];
  for (const flag of FLAGS) {
    words.push(flag.long);
    if (flag.short) words.push(flag.short);
  }
  return words;
}

/**
 * Builds the completion script for `shell`, completing `--off`/`--warn`/
 * `--error` with the ids of every rule in `rules`.
 */
export function generateCompletion(shell: CompletionShell, rules: Rule[]): string {
  switch (shell) {
    case 'bash':
      return bashCompletion(rules);
    case 'zsh':
      return zshCompletion(rules);
    case 'fish':
      return fishCompletion(rules);
    case 'powershell':
      return generatePowerShellCompletion(rules);
    case 'nushell':
      return generateNushellCompletion(rules);
    case 'elvish':
      return generateElvishCompletion(rules);
  }
}

function bashValueCase(): string[] {
  const lines: string[] = [];
  for (const flag of FLAGS) {
    if (flag.values === undefined) continue;
    const patterns = [flag.long, ...(flag.short ? [flag.short] : [])].join('|');
    lines.push(`    ${patterns})`);
    lines.push(`      COMPREPLY=( $(compgen -W "${flag.values.join(' ')}" -- "$cur") )`);
    lines.push('      return 0');
    lines.push('      ;;');
  }
  for (const flag of RULE_FLAGS) {
    lines.push(`    ${flag})`);
    lines.push('      COMPREPLY=( $(compgen -W "$rules" -- "$cur") )');
    lines.push('      return 0');
    lines.push('      ;;');
  }
  return lines;
}

function bashCompletion(rules: Rule[]): string {
  const ids = ruleIds(rules);
  return [
    '# stellar-toml-lint completion for bash.',
    '# Load it with: eval "$(stellar-toml-lint --completion bash)"',
    '_stellar_toml_lint() {',
    '  local cur prev rules',
    '  COMPREPLY=()',
    '  cur="${COMP_WORDS[COMP_CWORD]}"',
    '  prev="${COMP_WORDS[COMP_CWORD-1]}"',
    `  rules="${ids.join(' ')}"`,
    '',
    '  case "$prev" in',
    ...bashValueCase(),
    '  esac',
    '',
    '  if [[ "$cur" == -* ]]; then',
    `    COMPREPLY=( $(compgen -W "${flagWords().join(' ')}" -- "$cur") )`,
    '    return 0',
    '  fi',
    '',
    '  COMPREPLY=( $(compgen -f -- "$cur") )',
    '}',
    'complete -F _stellar_toml_lint stellar-toml-lint',
    '',
  ].join('\n');
}

function zshCompletion(rules: Rule[]): string {
  const ids = ruleIds(rules);
  const lines: string[] = [
    '#compdef stellar-toml-lint',
    '# stellar-toml-lint completion for zsh.',
    '# Load it with: eval "$(stellar-toml-lint --completion zsh)"',
    '',
    '_stellar_toml_lint() {',
    '  local -a rules',
    `  rules=(${ids.join(' ')})`,
    '',
    '  _arguments -s \\',
  ];

  const entries: string[] = [];
  for (const flag of FLAGS) {
    const target = flag.short ? `{${flag.short},${flag.long}}` : flag.long;
    let spec = `'${target}[${flag.description.replace(/'/g, "'\\''")}]`;
    if (flag.values !== undefined) {
      spec += `:value:(${flag.values.join(' ')})`;
    } else if (flag.takesValue) {
      spec += ':value:_files';
    }
    entries.push(`    ${spec}' \\`);
  }
  for (const flag of RULE_FLAGS) {
    entries.push(`    '${flag}[rule id]:rule:($rules)' \\`);
  }
  entries.push("    '*:file:_files'");

  lines.push(...entries);
  lines.push('}');
  lines.push('');
  lines.push('_stellar_toml_lint "$@"');
  lines.push('');
  return lines.join('\n');
}

function fishCompletion(rules: Rule[]): string {
  const ids = ruleIds(rules);
  const lines: string[] = [
    '# stellar-toml-lint completion for fish.',
    '# Load it with: stellar-toml-lint --completion fish | source',
  ];

  for (const flag of FLAGS) {
    const parts = ['complete', '-c', 'stellar-toml-lint', '-l', flag.long.slice(2)];
    if (flag.short) parts.push('-s', flag.short.slice(1));
    parts.push('-d', `'${flag.description.replace(/'/g, "\\'")}'`);
    if (flag.values !== undefined) {
      parts.push('-r', '-a', `'${flag.values.join(' ')}'`);
    } else if (flag.takesValue) {
      parts.push('-r', '-F');
    }
    lines.push(parts.join(' '));
  }

  for (const flag of RULE_FLAGS) {
    lines.push(
      `complete -c stellar-toml-lint -l ${flag.slice(2)} -r -d 'Rule id' -a '${ids.join(' ')}'`,
    );
  }

  lines.push('');
  return lines.join('\n');
}

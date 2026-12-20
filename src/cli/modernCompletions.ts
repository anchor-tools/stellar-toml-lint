/**
 * Completion generators and flag metadata for modern structured shells.
 *
 * PowerShell 7, Nushell, and Elvish each have their own native completion
 * mechanism, but all three need the same facts: every flag, every `--format`
 * target, every `--preset` name, and every registered rule id. Those facts live
 * here once so the three scripts (and the legacy bash/zsh/fish generators in
 * `src/completion.ts`) cannot drift apart.
 */
import { PRESET_NAMES } from '../presets.js';
import type { Rule, RuleCategory } from '../types.js';

/** Shells with a dedicated modern completion generator. */
export type ModernCompletionShell = 'powershell' | 'nushell' | 'elvish';

/** Every shell the modern module can emit. */
export const MODERN_COMPLETION_SHELLS: readonly ModernCompletionShell[] = [
  'powershell',
  'nushell',
  'elvish',
];

/** Every shell accepted by `--completion`. */
const ALL_COMPLETION_SHELLS = ['bash', 'zsh', 'fish', ...MODERN_COMPLETION_SHELLS] as const;

/** `--format` choices, kept in step with the `Format` union in `cli.ts`. */
export const FORMATS = [
  'text',
  'json',
  'ndjson',
  'sarif',
  'github',
  'junit',
  'html',
  'checkstyle',
  'markdown',
  'unix',
  'table-json',
  'syslog',
  'journald',
] as const;

/** `--graph` choices. */
export const GRAPH_FORMATS = ['mermaid', 'dot'] as const;

/** Every rule category accepted by `--category`. */
export const RULE_CATEGORIES: readonly RuleCategory[] = [
  'file',
  'general',
  'documentation',
  'principals',
  'currencies',
  'validators',
  'network',
  'security',
  'policy',
  'sep12',
  'gitops',
];

export interface FlagSpec {
  /** Long form, e.g. `--format`. */
  long: string;
  /** Short form when the CLI defines one, e.g. `-f`. */
  short?: string;
  /** One-line description shown by zsh, fish, PowerShell, and Nushell. */
  description: string;
  /** Fixed suggestions for the flag's value, when it takes one. */
  values?: readonly string[];
  /** The flag takes a value with no fixed suggestion set (paths, URLs, ...). */
  takesValue?: boolean;
}

/**
 * Every flag the CLI parses, with the metadata each shell generator needs.
 * Declared once so all six scripts advertise the same flag set.
 */
export const FLAGS: readonly FlagSpec[] = [
  { long: '--domain', short: '-d', description: 'Domain serving the file', takesValue: true },
  { long: '--format', short: '-f', description: 'Output format', values: FORMATS },
  { long: '--strict', description: 'Treat warnings as errors' },
  { long: '--max-warnings', description: 'Fail if warnings exceed n', takesValue: true },
  { long: '--off', description: 'Disable a rule' },
  { long: '--error', description: 'Raise a rule to error' },
  { long: '--warn', description: 'Lower a rule to warning' },
  { long: '--preset', description: 'Role-based rule bundle', values: PRESET_NAMES },
  { long: '--interactive', short: '-i', description: 'Full-screen dashboard of the findings' },
  { long: '--lsp', description: 'Run as a Language Server on stdio' },
  { long: '--quiet', short: '-q', description: 'Report errors only' },
  { long: '--watch', short: '-w', description: 'Re-lint when files change' },
  {
    long: '--workspaces',
    description: 'Auto-discover and lint pnpm, npm, or Cargo workspace packages',
  },
  {
    long: '--workspace',
    description: 'Filter workspace packages by name or path',
    takesValue: true,
  },
  { long: '--accessible', description: 'Screen-reader friendly output' },
  { long: '--accessible-brief', description: '--accessible without suggestion or spec lines' },
  { long: '--show-help-urls', description: 'Print the spec link for each finding' },
  { long: '--no-suggestions', description: 'Hide diagnostic suggestions' },
  { long: '--health-check', description: 'Ping declared endpoint URLs' },
  { long: '--check-network', description: 'Verify accounts and endpoints online' },
  { long: '--verify-sep10', description: 'Verify SEP-10 nonce replay resistance' },
  { long: '--audit-quotes', description: 'Verify SEP-38 quote execution through SEP-6' },
  {
    long: '--audit-sep38-spreads',
    description: 'Compare SEP-38 indicative and firm quote spreads across trade tiers',
  },
  {
    long: '--audit-sep38-volatility',
    description: 'Sample SEP-38 quotes through simulated market shocks',
  },
  {
    long: '--audit-sep6-polling',
    description: 'Check SEP-6 transaction polling idempotency and rate limits',
  },
  { long: '--audit-sep10-jwt', description: 'Decode and verify a supplied SEP-10 JWT' },
  { long: '--test-sep12-upload', description: 'Test SEP-12 verification upload rejection' },
  { long: '--sep10-token', description: 'SEP-10 JWT for authenticated audits', takesValue: true },
  { long: '--transaction-id', description: 'SEP-6 transaction id to poll', takesValue: true },
  {
    long: '--audit-unicode-security',
    description: 'Detect bidi overrides and invisible character spoofing',
  },
  {
    long: '--audit-consumer-protection',
    description: 'Verify complaints, disputes, and license disclosures',
  },
  {
    long: '--audit-sep30-recovery',
    description: 'Verify SEP-30 recovery servers and signing keys',
  },
  { long: '--verify-promotions', description: 'Verify promotional fee claims against quotes' },
  {
    long: '--audit-sep10-isolation',
    description: 'Audit SEP-10 network isolation boundaries',
  },
  {
    long: '--audit-federation-security',
    description: 'Probe FEDERATION_SERVER for injection leaks',
  },
  { long: '--verify-federation-srv', description: 'Check federation SRV DNS records' },
  {
    long: '--audit-cors',
    description: 'Audit endpoint CORS policies for wildcard and credential exposure',
  },
  {
    long: '--audit-asset-security',
    description: 'Audit linked asset content types and SVG script vectors',
  },
  {
    long: '--audit-clickjacking',
    description: 'Audit interactive endpoints for frame-ancestors framing defenses',
  },
  {
    long: '--audit-k8s-manifests',
    description: 'Audit Kubernetes manifest paths',
    takesValue: true,
  },
  {
    long: '--audit-iac',
    description: 'Audit Terraform and Ansible deployment files',
    takesValue: true,
  },
  { long: '--audit-hsts', description: 'Check HSTS headers against browser preload criteria' },
  { long: '--audit-kyc-fsm', description: 'Audit SEP-12 customer status state machines' },
  { long: '--audit-emergency-pause', description: 'Check bridge pause authority guards' },
  { long: '--audit-bridge-quorum', description: 'Check bridge relayer quorum thresholds' },
  {
    long: '--audit-bridge-replays',
    description: 'Match bridge lock and mint events for replay risk',
    takesValue: true,
  },
  {
    long: '--audit-burn-redemptions',
    description: 'Verify wrapped-asset redemption burn evidence',
    takesValue: true,
  },
  { long: '--audit-erc4626-vaults', description: 'Audit ERC-4626 collateral vault share prices' },
  { long: '--audit-esg-disclosures', description: 'Verify organization ESG disclosures' },
  { long: '--audit-opentelemetry', description: 'Probe W3C trace-context propagation' },
  { long: '--audit-dns-takeover', description: 'Check dangling DNS records' },
  { long: '--audit-secrets', description: 'Halt on leaked seeds, tokens, and keys' },
  { long: '--audit-ssrf', description: 'Flag URLs resolving to private or loopback IPs' },
  { long: '--audit-vault-secrets', description: 'Audit Vault secret engine configuration' },
  { long: '--audit-reentrancy', description: 'Audit Soroban WASM for reentrancy guards' },
  { long: '--crawl-peers', description: 'Discover and audit overlay peers' },
  { long: '--monitor-heartbeat', description: 'Monitor overlay heartbeat latency and jitter' },
  { long: '--timeout', description: 'Heartbeat monitoring window in seconds', takesValue: true },
  {
    long: '--verify-tier1-alignment',
    description: 'Check quorum slices against the Tier-1 validator catalog',
  },
  { long: '--tier1-catalog', description: 'Custom Tier-1 catalog JSON file', takesValue: true },
  { long: '--verify-dnssec', description: 'Compare DNSSEC-validating DNS resolvers' },
  { long: '--check-contracts', description: 'Verify Soroban contract TTL liveliness' },
  {
    long: '--audit-events',
    description: 'Audit Soroban contract event schemas and indexing topics',
  },
  { long: '--soroban-rpc', description: 'Soroban RPC endpoint', takesValue: true },
  { long: '--mock-fixtures', description: 'Serve network checks from fixtures', takesValue: true },
  { long: '--webhook-slack', description: 'Slack webhook URL', takesValue: true },
  { long: '--webhook-discord', description: 'Discord webhook URL', takesValue: true },
  { long: '--badge-svg', description: 'Write an SVG compliance badge', takesValue: true },
  { long: '--badge-json', description: 'Write a Shields.io JSON endpoint', takesValue: true },
  { long: '--export-ap-config', description: 'Export Anchor Platform YAML config' },
  { long: '--generate-openapi', description: 'Write an OpenAPI 3.1 spec', takesValue: true },
  { long: '--graph', description: 'Generate an architecture diagram', values: GRAPH_FORMATS },
  { long: '--graph-contracts', description: 'Include Soroban contracts in the diagram' },
  { long: '--graph-validators', description: 'Include validators in the diagram' },
  { long: '--graph-color', description: 'Color diagram nodes by protocol type' },
  { long: '--policy', description: 'Evaluate an enterprise policy file', takesValue: true },
  { long: '--verify-attestations', description: 'Verify reserve attestation PDFs and age' },
  { long: '--verify-por-feed', description: 'Check Chainlink proof-of-reserve feeds' },
  { long: '--verify-solana-bridge', description: 'Check Solana escrow backing balances' },
  { long: '--follow-links', description: 'Fetch and lint linked currency TOML files' },
  { long: '--allow-key', description: 'Allow an additional top-level TOML key', takesValue: true },
  { long: '--rules-dir', description: 'Load plugin rules from a directory', takesValue: true },
  { long: '--plugin', description: 'Load a plugin rule module', takesValue: true },
  { long: '--sort-keys', description: 'Reorder table keys into canonical order' },
  { long: '--detect-orphans', description: 'Report keys and tables that configure nothing' },
  { long: '--prune-orphaned', description: 'Remove orphaned keys and tables' },
  { long: '--dry-run', description: 'Preview changes without writing files' },
  {
    long: '--verify-wasm-streaming',
    description: 'Check WASM streaming MIME and instantiate performance',
    takesValue: true,
  },
  {
    long: '--run-sandboxed-plugin',
    description: 'Run a WASM plugin in the WASI sandbox',
    takesValue: true,
  },
  { long: '--sandbox-fuel', description: 'WASI sandbox instruction budget', takesValue: true },
  {
    long: '--audit-offline-pwa',
    description: 'Audit a service worker or PWA manifest',
    takesValue: true,
  },
  {
    long: '--audit-edge-compatibility',
    description: 'Check a bundle for edge runtime compatibility',
    takesValue: true,
  },
  { long: '--json-schema', description: 'Print a JSON Schema for stellar.toml' },
  { long: '--color', description: 'Force colour on' },
  { long: '--no-color', description: 'Force colour off' },
  { long: '--list-rules', description: 'Print every rule and exit' },
  {
    long: '--category',
    description: 'Filter --list-rules by category',
    values: RULE_CATEGORIES,
  },
  { long: '--fixable-only', description: 'Show only rules with an autofix in --list-rules' },
  { long: '--explain', description: 'Explain one rule id and exit', takesValue: true },
  { long: '--fix', description: 'Apply all mechanically safe fixes in place' },
  { long: '--fix-interactive', description: 'Review each fix hunk before writing it' },
  {
    long: '--completion',
    description: 'Print a shell completion script',
    values: [...['bash', 'zsh', 'fish'], ...MODERN_COMPLETION_SHELLS],
  },
  { long: '--version', short: '-v', description: 'Print the version' },
  { long: '--help', short: '-h', description: 'Print usage' },
];

/** Rule-override flags, which complete to the registered rule ids. */
export const RULE_FLAGS = ['--off', '--error', '--warn', '--explain'] as const;

function ruleIds(rules: Rule[]): string[] {
  return rules.map((rule) => rule.id).sort();
}

function flagWords(): string[] {
  const words: string[] = [];
  for (const flag of FLAGS) {
    words.push(flag.long);
    if (flag.short) words.push(flag.short);
  }
  return words;
}

function powershellQuote(value: string): string {
  return `'${value.replace(/'/g, "''")}'`;
}

function nuQuote(value: string): string {
  return `'${value.replace(/'/g, "''")}'`;
}

function elvishQuote(value: string): string {
  if (value.includes("'")) return `"${value.replace(/["\\]/g, '\\$&')}"`;
  return `'${value}'`;
}

function valueFlagSet(flag: FlagSpec): string[] {
  const names = [flag.long, ...(flag.short ? [flag.short] : [])];
  return names;
}

/**
 * PowerShell 7 native argument completer.
 *
 * Uses `Register-ArgumentCompleter -Native` so it works for an external binary
 * path or alias, and completes flag values based on the previous command
 * element.
 */
export function generatePowerShellCompletion(rules: Rule[]): string {
  const ids = ruleIds(rules);
  const array = (values: readonly string[]): string =>
    `@(${values.map(powershellQuote).join(', ')})`;
  const completeFor: string[] = [];
  for (const flag of FLAGS) {
    if (flag.values === undefined) continue;
    const target =
      flag.long === '--format'
        ? '$formats'
        : flag.long === '--preset'
          ? '$presets'
          : array(flag.values);
    for (const name of valueFlagSet(flag)) {
      completeFor.push(`        ${powershellQuote(name)} = ${target}`);
    }
  }
  const lines: string[] = [
    '# stellar-toml-lint completion for PowerShell 7.',
    '# Load it with: stellar-toml-lint --completion powershell | Out-String | Invoke-Expression',
    "Register-ArgumentCompleter -Native -CommandName 'stellar-toml-lint' -ScriptBlock {",
    '    param($wordToComplete, $commandAst, $cursorPosition)',
    '    $flags = @(',
    ...flagWords().map((word) => `        ${powershellQuote(word)}`),
    '    )',
    '    $formats = @(',
    ...FORMATS.map((format) => `        ${powershellQuote(format)}`),
    '    )',
    '    $presets = @(',
    ...PRESET_NAMES.map((preset) => `        ${powershellQuote(preset)}`),
    '    )',
    '    $rules = @(',
    ...ids.map((id) => `        ${powershellQuote(id)}`),
    '    )',
    '    $elements = $commandAst.CommandElements',
    "    $previous = if ($elements.Count -ge 2) { $elements[$elements.Count - 2].Extent.Text } else { '' }",
    '    $completeFor = @{',
    ...completeFor,
    '    }',
    '    $ruleFlags = @(',
    ...RULE_FLAGS.map((flag) => `        ${powershellQuote(flag)}`),
    '    )',
    '    $suggestions = if ($completeFor.ContainsKey($previous)) {',
    '        $completeFor[$previous]',
    '    } elseif ($ruleFlags -contains $previous) {',
    '        $rules',
    "    } elseif ($wordToComplete.StartsWith('-')) {",
    '        $flags',
    '    } else {',
    '        $rules',
    '    }',
    '    $suggestions | Where-Object { $_ -like "$wordToComplete*" } | ForEach-Object {',
    "        [System.Management.Automation.CompletionResult]::new($_, $_, 'ParameterValue', $_)",
    '    }',
    '}',
    '',
  ];
  return lines.join('\n');
}

/**
 * Nushell external completion using a typed `extern` signature plus custom
 * completion functions. The lists are generated from the same registries as
 * the legacy scripts.
 */
export function generateNushellCompletion(rules: Rule[]): string {
  const ids = ruleIds(rules);
  const lines: string[] = [
    '# stellar-toml-lint completion for Nushell.',
    '# Load it with: stellar-toml-lint --completion nushell | save -f ~/.config/nushell/completions/stellar-toml-lint.nu',
    '',
    'def "nu-complete stellar-toml-lint rules" [] {',
    `  [ ${ids.map(nuQuote).join(' ')} ]`,
    '}',
    '',
    'def "nu-complete stellar-toml-lint presets" [] {',
    `  [ ${PRESET_NAMES.map(nuQuote).join(' ')} ]`,
    '}',
    '',
    'def "nu-complete stellar-toml-lint formats" [] {',
    `  [ ${FORMATS.map(nuQuote).join(' ')} ]`,
    '}',
    '',
    'def "nu-complete stellar-toml-lint categories" [] {',
    `  [ ${RULE_CATEGORIES.map(nuQuote).join(' ')} ]`,
    '}',
    '',
    'def "nu-complete stellar-toml-lint graphs" [] {',
    `  [ ${GRAPH_FORMATS.map(nuQuote).join(' ')} ]`,
    '}',
    '',
    'def "nu-complete stellar-toml-lint shells" [] {',
    `  [ ${ALL_COMPLETION_SHELLS.map(nuQuote).join(' ')} ]`,
    '}',
    '',
    'extern "stellar-toml-lint" [',
  ];

  for (const flag of FLAGS) {
    const short = flag.short ? `(${flag.short})` : '';
    const head = `${flag.long}${short}`;
    let type = '';
    if ((RULE_FLAGS as readonly string[]).includes(flag.long)) {
      type = ': string@"nu-complete stellar-toml-lint rules"';
    } else if (flag.values !== undefined) {
      const completers: Record<string, string> = {
        '--format': 'formats',
        '--preset': 'presets',
        '--graph': 'graphs',
        '--category': 'categories',
        '--completion': 'shells',
      };
      const completer = completers[flag.long] as string;
      type = `: string@"nu-complete stellar-toml-lint ${completer}"`;
    } else if (flag.takesValue) {
      type = ': string';
    }
    lines.push(`  ${head}${type} # ${flag.description}`);
  }

  lines.push('  ...args: path');
  lines.push(']');
  lines.push('');
  return lines.join('\n');
}

/**
 * Elvish argument completer. Values are assembled from the static flag/format/
 * preset metadata and the live rule ids.
 */
export function generateElvishCompletion(rules: Rule[]): string {
  const ids = ruleIds(rules);
  const lines: string[] = [
    '# stellar-toml-lint completion for Elvish.',
    '# Load it with: stellar-toml-lint --completion elvish | eval (slurp)',
    '',
    'set edit:completion:arg-completer[stellar-toml-lint] = {|@words|',
    `  var flags = [ ${flagWords().map(elvishQuote).join(' ')} ]`,
    `  var formats = [ ${FORMATS.map(elvishQuote).join(' ')} ]`,
    `  var presets = [ ${PRESET_NAMES.map(elvishQuote).join(' ')} ]`,
    `  var graphs = [ ${GRAPH_FORMATS.map(elvishQuote).join(' ')} ]`,
    `  var categories = [ ${RULE_CATEGORIES.map(elvishQuote).join(' ')} ]`,
    `  var shells = [ ${ALL_COMPLETION_SHELLS.map(elvishQuote).join(' ')} ]`,
    `  var rules = [ ${ids.map(elvishQuote).join(' ')} ]`,
    "  var prev = ''",
    '  if (> (count $words) 1) {',
    '    set prev = $words[(- (count $words) 2)]',
    '  }',
    `  if (eq $prev ${elvishQuote('--format')}) { put $formats } elif (eq $prev ${elvishQuote('-f')}) { put $formats } elif (eq $prev ${elvishQuote('--preset')}) { put $presets } elif (eq $prev ${elvishQuote('--graph')}) { put $graphs } elif (eq $prev ${elvishQuote('--category')}) { put $categories } elif (eq $prev ${elvishQuote('--completion')}) { put $shells } elif (eq $prev ${elvishQuote('--off')}) { put $rules } elif (eq $prev ${elvishQuote('--error')}) { put $rules } elif (eq $prev ${elvishQuote('--warn')}) { put $rules } elif (eq $prev ${elvishQuote('--explain')}) { put $rules } else { put $flags $rules }`,
    '}',
    '',
  ];
  return lines.join('\n');
}

/** Runs a lightweight structural syntax check over a generated modern script. */
export function validateCompletionScript(
  shell: ModernCompletionShell,
  script: string,
): { valid: boolean; errors: string[] } {
  const errors: string[] = [];
  if (script.trim() === '') errors.push('completion script is empty');

  const required =
    shell === 'powershell'
      ? 'Register-ArgumentCompleter'
      : shell === 'nushell'
        ? 'extern "stellar-toml-lint"'
        : 'set edit:completion:arg-completer[stellar-toml-lint]';
  if (!script.includes(required)) errors.push(`missing required ${shell} entry point`);

  const pairs: Record<string, string> = { '}': '{', ']': '[', ')': '(' };
  const stack: string[] = [];
  let quote: string | undefined;
  let comment = false;

  for (let i = 0; i < script.length; i++) {
    const char = script[i] as string;
    const next = script[i + 1];
    if (comment) {
      if (char === '\n') comment = false;
      continue;
    }
    if (quote !== undefined) {
      if (char === '\\' && quote === '"') {
        i++;
        continue;
      }
      if (shell !== 'elvish' && quote === "'" && char === "'" && next === "'") {
        i++;
        continue;
      }
      if (char === quote) quote = undefined;
      continue;
    }
    if (char === '#') {
      comment = true;
      continue;
    }
    if (char === '"' || char === "'") {
      quote = char;
      continue;
    }
    if (char === '{' || char === '[' || char === '(') {
      stack.push(char);
      continue;
    }
    const opener = pairs[char];
    if (opener !== undefined) {
      const top = stack.pop();
      if (top !== opener) {
        errors.push(`unbalanced ${char} at offset ${i}`);
        return { valid: false, errors };
      }
    }
  }
  if (quote !== undefined) errors.push(`unterminated ${quote} string`);
  if (stack.length > 0) errors.push(`unclosed ${stack[stack.length - 1] as string} block`);

  return { valid: errors.length === 0, errors };
}

#!/usr/bin/env node
/**
 * Command line entry point.
 *
 * Argument parsing is hand-rolled rather than pulled from a library: the flag
 * set is small and stable, and a linter that anchors run in CI benefits from a
 * dependency tree small enough to audit by eye.
 */
import { readFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { basename, join } from 'node:path';
import process from 'node:process';
import { lint, lintDomain } from './lint.js';
import { formatGithub, formatJson, formatSarif, formatText } from './reporters.js';
import { allRules } from './rules/index.js';
import {
  HorizonEffectsWatchdog,
  FileCursorStore,
  IncidentWebhookDispatcher,
} from './horizon/effectsWatchdog.js';
import {
  FriendbotSandboxHarness,
  MainnetSafetyGuardError,
  resolveSandboxNetwork,
} from './horizon/friendbotSandbox.js';
import { LedgerHashChainVerifier } from './horizon/ledgerHashChainVerifier.js';
import {
  RpcFeeVersionMatrixTester,
  renderFeeVersionJson,
  renderFeeVersionMarkdown,
} from './horizon/rpcFeeVersionTester.js';
import type { LintResult, RuleOverrides, Severity } from './types.js';

const VERSION = '0.1.0';
const DEFAULT_PATH = 'stellar.toml';

type Format = 'text' | 'json' | 'sarif' | 'github';

interface Cli {
  noSuggestions?: boolean;
  paths: string[];
  domain?: string;
  format: Format;
  strict: boolean;
  color?: boolean;
  quiet: boolean;
  showHelp: boolean;
  rules: RuleOverrides;
  maxWarnings?: number;
}

const USAGE = `stellar-toml-lint ${VERSION}

Validate a Stellar Info File (stellar.toml) against SEP-1 — offline.

USAGE
  stellar-toml-lint [file...]            Lint local files (default: ./stellar.toml)
  stellar-toml-lint --domain <domain>    Fetch and lint https://<domain>/.well-known/stellar.toml
  cat stellar.toml | stellar-toml-lint - Lint stdin

OPTIONS
  -d, --domain <domain>   Domain serving the file. Enables CORS, content-type and
                          ORG_URL same-domain checks. Fetches unless files are given.
  -f, --format <fmt>      text (default), json, sarif, or github
      --strict            Treat warnings as errors
      --max-warnings <n>  Fail if warnings exceed n
      --off <rule>        Disable a rule (repeatable)
      --error <rule>      Raise a rule to error (repeatable)
      --warn <rule>       Lower a rule to warning (repeatable)
  -q, --quiet             Report errors only
      --show-help-urls    Print the spec link for each finding
      --no-suggestions    Hide diagnostic suggestions in the output
      --color / --no-color
      --list-rules        Print every rule and exit
  -v, --version
  -h, --help

EXIT CODES
  0  no errors            1  errors found            2  bad usage or I/O failure

EXAMPLES
  stellar-toml-lint public/.well-known/stellar.toml
  stellar-toml-lint --domain example.com --strict
  stellar-toml-lint -f sarif > results.sarif

HORIZON COMMANDS
  stellar-toml-lint audit-rpc-feestats --urls <u1,u2>
                          Compare getFeeStats and getVersionInfo across RPC providers
  stellar-toml-lint watch-effects --domain <domain> [--once]
                          Watch privileged accounts for governance changes
  stellar-toml-lint sandbox provision --network testnet|futurenet
                          Fund an ephemeral Friendbot sandbox account
  stellar-toml-lint verify-ledger-chain --file <ledger.xdr.gz>
                          Verify LedgerHeaderHistoryEntry hash-chain continuity
`;

const SUBCOMMANDS = new Set([
  'audit-rpc-feestats',
  'watch-effects',
  'sandbox',
  'verify-ledger-chain',
]);

async function main(argv: string[]): Promise<number> {
  const command = argv[0];
  if (command !== undefined && SUBCOMMANDS.has(command)) {
    try {
      return await runSubcommand(command, argv.slice(1));
    } catch (error) {
      const text =
        error instanceof MainnetSafetyGuardError
          ? `${error.name}: ${error.message}`
          : message(error);
      process.stderr.write(`${text}\n`);
      return 2;
    }
  }

  let cli: Cli;
  try {
    const parsed = parseArgs(argv);
    if (parsed === 'handled') return 0;
    cli = parsed;
  } catch (error) {
    process.stderr.write(`${message(error)}\n\nRun with --help for usage.\n`);
    return 2;
  }

  const color = cli.color ?? shouldUseColor();
  const results: { name: string; result: LintResult }[] = [];

  try {
    if (cli.domain && cli.paths.length === 0) {
      results.push({
        name: cli.domain,
        result: await lintDomain(cli.domain, { strict: cli.strict, rules: cli.rules }),
      });
    } else {
      const paths = cli.paths.length > 0 ? cli.paths : [DEFAULT_PATH];
      for (const path of paths) {
        const source = path === '-' ? await readStdin() : await readFile(path, 'utf8');
        results.push({
          name: path === '-' ? 'stdin' : path,
          result: lint(source, {
            strict: cli.strict,
            rules: cli.rules,
            ...(cli.domain ? { domain: cli.domain } : {}),
          }),
        });
      }
    }
  } catch (error) {
    process.stderr.write(`${message(error)}\n`);
    return 2;
  }

  for (const { name, result } of results) {
    const filtered = cli.quiet
      ? { ...result, diagnostics: result.diagnostics.filter((d) => d.severity === 'error') }
      : result;

    process.stdout.write(render(filtered, name, cli, color));
  }

  return verdict(results, cli) ? 0 : 1;
}

function render(result: LintResult, name: string, cli: Cli, color: boolean): string {
  switch (cli.format) {
    case 'json':
      return formatJson(result, name);
    case 'sarif':
      return formatSarif(result, name, VERSION);
    case 'github':
      return formatGithub(result, name);
    case 'text':
      return formatText(result, {
        filename: name,
        color,
        showHelp: cli.showHelp,
        showSuggestions: !cli.noSuggestions,
        errorsOnly: cli.quiet,
      });
  }
}

/** Combines per-file verdicts, including the `--max-warnings` threshold. */
function verdict(results: { result: LintResult }[], cli: Cli): boolean {
  const totals = results.reduce(
    (acc, { result }) => {
      acc.error += result.counts.error;
      acc.warning += result.counts.warning;
      return acc;
    },
    { error: 0, warning: 0 },
  );

  if (totals.error > 0) return false;
  if (cli.strict && totals.warning > 0) return false;
  if (cli.maxWarnings !== undefined && totals.warning > cli.maxWarnings) return false;
  return true;
}

function parseArgs(argv: string[]): Cli | 'handled' {
  const cli: Cli = {
    paths: [],
    format: 'text',
    strict: false,
    quiet: false,
    showHelp: false,
    rules: {},
  };

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i] as string;

    switch (arg) {
      case '-h':
      case '--help':
        process.stdout.write(USAGE);
        return 'handled';

      case '-v':
      case '--version':
        process.stdout.write(`${VERSION}\n`);
        return 'handled';

      case '--list-rules':
        process.stdout.write(listRules());
        return 'handled';

      case '-d':
      case '--domain':
        cli.domain = requireValue(argv, ++i, arg);
        break;

      case '-f':
      case '--format': {
        const value = requireValue(argv, ++i, arg);
        if (!isFormat(value)) {
          throw new Error(`Unknown format "${value}". Expected text, json, sarif, or github.`);
        }
        cli.format = value;
        break;
      }

      case '--strict':
        cli.strict = true;
        break;

      case '--no-suggestions':
        cli.noSuggestions = true;
        break;

      case '--max-warnings': {
        const value = Number(requireValue(argv, ++i, arg));
        if (!Number.isInteger(value) || value < 0) {
          throw new Error('--max-warnings expects a non-negative integer.');
        }
        cli.maxWarnings = value;
        break;
      }

      case '--off':
      case '--error':
      case '--warn': {
        const id = requireValue(argv, ++i, arg);
        assertKnownRule(id);
        cli.rules[id] = arg === '--off' ? 'off' : (arg.slice(2) as Severity);
        break;
      }

      case '-q':
      case '--quiet':
        cli.quiet = true;
        break;

      case '--show-help-urls':
        cli.showHelp = true;
        break;

      case '--color':
        cli.color = true;
        break;

      case '--no-color':
        cli.color = false;
        break;

      default:
        if (arg.startsWith('--')) throw new Error(`Unknown option "${arg}".`);
        cli.paths.push(arg);
    }
  }

  return cli;
}

interface SubcommandArgs {
  values: Map<string, string>;
  booleans: Set<string>;
  positionals: string[];
}

function parseSubcommandArgs(
  argv: string[],
  valueFlags: string[],
  booleanFlags: string[] = [],
): SubcommandArgs {
  const values = new Map<string, string>();
  const booleans = new Set<string>();
  const positionals: string[] = [];
  const valueSet = new Set(valueFlags);
  const booleanSet = new Set(booleanFlags);

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i] as string;
    if (booleanSet.has(arg)) {
      booleans.add(arg);
      continue;
    }
    if (valueSet.has(arg)) {
      values.set(arg, requireValue(argv, ++i, arg));
      continue;
    }
    if (arg.startsWith('-')) throw new Error(`Unknown option "${arg}".`);
    positionals.push(arg);
  }
  return { values, booleans, positionals };
}

async function runSubcommand(command: string, argv: string[]): Promise<number> {
  switch (command) {
    case 'audit-rpc-feestats':
      return runAuditRpcFeeStats(argv);
    case 'watch-effects':
      return runWatchEffects(argv);
    case 'sandbox':
      return runSandbox(argv);
    case 'verify-ledger-chain':
      return runVerifyLedgerChain(argv);
    default:
      throw new Error(`Unknown command "${command}".`);
  }
}

async function runAuditRpcFeeStats(argv: string[]): Promise<number> {
  const args = parseSubcommandArgs(argv, [
    '--urls',
    '--format',
    '--stellar-toml',
    '--min-protocol',
  ]);
  const rawUrls = args.values.get('--urls');
  if (!rawUrls) throw new Error('audit-rpc-feestats requires --urls <u1,u2>.');
  const urls = rawUrls
    .split(',')
    .map((value) => value.trim())
    .filter((value) => value.length > 0);
  if (urls.length === 0) throw new Error('--urls must contain at least one URL.');

  const format = args.values.get('--format') ?? 'md';
  if (format !== 'md' && format !== 'markdown' && format !== 'json') {
    throw new Error(`Unknown format "${format}". Expected md or json.`);
  }

  const stellarTomlPath = args.values.get('--stellar-toml');
  const stellarToml = stellarTomlPath ? await readFile(stellarTomlPath, 'utf8') : undefined;
  const minProtocolRaw = args.values.get('--min-protocol');
  let minProtocolVersion: number | undefined;
  if (minProtocolRaw !== undefined) {
    const parsed = Number(minProtocolRaw);
    if (!Number.isInteger(parsed) || parsed < 0) {
      throw new Error('--min-protocol expects a non-negative integer.');
    }
    minProtocolVersion = parsed;
  }

  const report = await new RpcFeeVersionMatrixTester().run(urls, {
    ...(stellarToml !== undefined ? { stellarToml } : {}),
    ...(minProtocolVersion !== undefined ? { minProtocolVersion } : {}),
  });
  process.stdout.write(
    format === 'json' ? renderFeeVersionJson(report) : renderFeeVersionMarkdown(report),
  );
  return report.ok ? 0 : 1;
}

async function runWatchEffects(argv: string[]): Promise<number> {
  const args = parseSubcommandArgs(
    argv,
    ['--domain', '--horizon', '--cursor-file', '--webhook', '--limit'],
    ['--once'],
  );
  const domain = args.values.get('--domain');
  if (!domain) throw new Error('watch-effects requires --domain <domain>.');
  const host = domain.replace(/^https?:\/\//, '').replace(/\/.*$/, '');
  const tomlUrl = `https://${host}/.well-known/stellar.toml`;
  const response = await fetch(tomlUrl);
  if (!response.ok) {
    throw new Error(`${tomlUrl} returned HTTP ${response.status}`);
  }
  const stellarToml = await response.text();

  const limitRaw = args.values.get('--limit');
  let pollLimit = 200;
  if (limitRaw !== undefined) {
    const parsed = Number(limitRaw);
    if (!Number.isInteger(parsed) || parsed <= 0) {
      throw new Error('--limit expects a positive integer.');
    }
    pollLimit = parsed;
  }

  const cursorFile =
    args.values.get('--cursor-file') ?? join(tmpdir(), 'stellar-toml-lint-effects-cursor.json');
  const webhook = args.values.get('--webhook');
  const horizonUrl = args.values.get('--horizon');
  const watchdog = new HorizonEffectsWatchdog(stellarToml, {
    ...(horizonUrl ? { horizonUrl } : {}),
    cursorStore: new FileCursorStore(cursorFile),
    ...(webhook ? { dispatcher: new IncidentWebhookDispatcher(webhook) } : {}),
    pollLimit,
  });

  if (args.booleans.has('--once')) {
    const result = await watchdog.pollOnce();
    process.stdout.write(`${JSON.stringify(result, null, 2)}\n`);
    return result.ok ? 0 : 1;
  }

  const controller = new AbortController();
  const stop = (): void => controller.abort();
  process.once('SIGINT', stop);
  process.once('SIGTERM', stop);
  try {
    const result = await watchdog.watch(controller.signal);
    process.stdout.write(`${JSON.stringify(result, null, 2)}\n`);
    return result.ok ? 0 : 1;
  } finally {
    process.off('SIGINT', stop);
    process.off('SIGTERM', stop);
  }
}

async function runSandbox(argv: string[]): Promise<number> {
  if (argv[0] !== 'provision') {
    throw new Error('Unknown sandbox command. Use: sandbox provision --network testnet|futurenet.');
  }
  const args = parseSubcommandArgs(
    argv.slice(1),
    [
      '--network',
      '--network-passphrase',
      '--set-home-domain',
      '--signers',
      '--merge-to',
      '--friendbot-url',
      '--horizon-url',
    ],
    ['--memo-required', '--no-toml', '--teardown'],
  );

  const networkInput = args.values.get('--network');
  const passphraseInput = args.values.get('--network-passphrase');
  // Guard at the CLI layer as well as inside the harness constructor.
  const network = resolveSandboxNetwork({
    ...(networkInput !== undefined ? { network: networkInput } : {}),
    ...(passphraseInput !== undefined ? { networkPassphrase: passphraseInput } : {}),
  });

  const friendbotUrl = args.values.get('--friendbot-url');
  const horizonUrl = args.values.get('--horizon-url');
  const harness = new FriendbotSandboxHarness({
    network,
    ...(passphraseInput !== undefined ? { networkPassphrase: passphraseInput } : {}),
    ...(friendbotUrl ? { friendbotUrl } : {}),
    ...(horizonUrl ? { horizonUrl } : {}),
  });

  const signersRaw = args.values.get('--signers');
  const signers = signersRaw
    ? signersRaw
        .split(',')
        .map((value) => value.trim())
        .filter((value) => value.length > 0)
    : [];
  const homeDomain = args.values.get('--set-home-domain');
  const mergeDestination = args.values.get('--merge-to');
  const result = await harness.provision({
    ...(homeDomain ? { homeDomain } : {}),
    ...(mergeDestination ? { mergeDestination } : {}),
    ...(args.booleans.has('--memo-required') ? { setMemoRequired: true } : {}),
    ...(args.booleans.has('--no-toml') ? { writeStellarToml: false } : {}),
    signers,
  });
  process.stdout.write(`${JSON.stringify(result, null, 2)}\n`);

  if (args.booleans.has('--teardown')) {
    const teardown = await harness.teardown();
    process.stdout.write(`${JSON.stringify({ teardown }, null, 2)}\n`);
  }
  return 0;
}

async function runVerifyLedgerChain(argv: string[]): Promise<number> {
  const args = parseSubcommandArgs(argv, ['--file', '--format']);
  const file = args.values.get('--file');
  if (!file) throw new Error('verify-ledger-chain requires --file <ledger.xdr.gz>.');
  const format = args.values.get('--format') ?? 'text';
  if (format !== 'text' && format !== 'json') {
    throw new Error(`Unknown format "${format}". Expected text or json.`);
  }

  const report = await new LedgerHashChainVerifier().verifyFile(file);
  if (format === 'json') {
    process.stdout.write(`${JSON.stringify(report, null, 2)}\n`);
  } else {
    const lines = [
      `Ledger chain: ${report.ok ? 'PASS' : 'FAIL'}`,
      `Checked ${report.entriesChecked} entries${
        report.firstLedgerSeq !== undefined && report.lastLedgerSeq !== undefined
          ? ` (ledger ${report.firstLedgerSeq}..${report.lastLedgerSeq})`
          : ''
      }`,
    ];
    for (const issue of report.issues) {
      lines.push(`- [${issue.kind}] ${issue.message}`);
    }
    process.stdout.write(`${lines.join('\n')}\n`);
  }
  return report.ok ? 0 : 1;
}

function requireValue(argv: string[], index: number, flag: string): string {
  const value = argv[index];
  if (value === undefined || value.startsWith('-')) {
    throw new Error(`${flag} expects a value.`);
  }
  return value;
}

function isFormat(value: string): value is Format {
  return value === 'text' || value === 'json' || value === 'sarif' || value === 'github';
}

/** Rejects typo'd rule ids rather than silently ignoring the override. */
function assertKnownRule(id: string): void {
  if (allRules.some((rule) => rule.id === id)) return;
  const near = allRules
    .map((rule) => rule.id)
    .filter((candidate) => candidate.includes(id) || id.includes(candidate.split('/')[1] ?? ''))
    .slice(0, 3);
  throw new Error(
    `Unknown rule "${id}".${near.length > 0 ? ` Did you mean: ${near.join(', ')}?` : ''} Run --list-rules to see them all.`,
  );
}

function listRules(): string {
  const width = Math.max(...allRules.map((r) => r.id.length));
  const lines = allRules.map(
    (r) => `  ${r.id.padEnd(width)}  ${r.severity.padEnd(7)}  ${r.description}`,
  );
  return `${allRules.length} rules\n\n${lines.join('\n')}\n`;
}

async function readStdin(): Promise<string> {
  const chunks: Buffer[] = [];
  for await (const chunk of process.stdin) chunks.push(Buffer.from(chunk));
  return Buffer.concat(chunks).toString('utf8');
}

/** Honours NO_COLOR and FORCE_COLOR, falling back to TTY detection. */
function shouldUseColor(): boolean {
  if (process.env.NO_COLOR) return false;
  if (process.env.FORCE_COLOR && process.env.FORCE_COLOR !== '0') return true;
  return process.stdout.isTTY === true;
}

function message(error: unknown): string {
  if (error instanceof Error) {
    const code = (error as NodeJS.ErrnoException).code;
    if (code === 'ENOENT') {
      const path = (error as NodeJS.ErrnoException).path ?? DEFAULT_PATH;
      return `Could not find ${path}. Pass a path, or use --domain to check a live site.`;
    }
    if (code === 'EISDIR') {
      const path = (error as NodeJS.ErrnoException).path ?? '';
      return `${path} is a directory. Point at the file, e.g. ${basename(path)}/stellar.toml.`;
    }
    return error.message;
  }
  return String(error);
}

main(process.argv.slice(2))
  .then((code) => process.exit(code))
  .catch((error: unknown) => {
    process.stderr.write(`Unexpected failure: ${message(error)}\n`);
    process.exit(2);
  });

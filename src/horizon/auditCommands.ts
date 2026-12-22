/**
 * CLI handlers for the Horizon/Core audit subcommands.
 */
import { readFile } from 'node:fs/promises';
import { parse } from 'smol-toml';
import { FeeBumpEnvelopeAuditor } from './feeBumpAuditor.js';
import { auditOrderbook } from './orderbookAnalyzer.js';
import { AsyncTxSubmissionVerifier } from './asyncTxVerifier.js';
import { StellarCoreConfigAuditor } from './stellarCoreConfigAuditor.js';
import {
  PathPaymentOpVerifier,
  type PathPaymentSimulationInput,
} from '../classic/pathPaymentOpVerifier.js';

export const AUDIT_COMMANDS = new Set([
  'audit-feebump',
  'audit-orderbook',
  'audit-horizon-async',
  'audit-core-cfg',
  'audit-path-payment',
]);

interface ParsedFlags {
  values: Map<string, string[]>;
  booleans: Set<string>;
  positionals: string[];
}

function parseFlags(
  args: string[],
  valueFlags: Set<string>,
  booleanFlags: Set<string> = new Set(),
): ParsedFlags {
  const values = new Map<string, string[]>();
  const booleans = new Set<string>();
  const positionals: string[] = [];
  for (let i = 0; i < args.length; i++) {
    const arg = args[i] as string;
    if (valueFlags.has(arg)) {
      const value = args[++i];
      if (value === undefined || value.startsWith('--')) {
        throw new Error(`${arg} expects a value.`);
      }
      const list = values.get(arg) ?? [];
      list.push(value);
      values.set(arg, list);
    } else if (booleanFlags.has(arg)) {
      booleans.add(arg);
    } else if (arg.startsWith('-')) {
      throw new Error(`Unknown option "${arg}".`);
    } else {
      positionals.push(arg);
    }
  }
  return { values, booleans, positionals };
}

function one(flags: ParsedFlags, name: string): string | undefined {
  return flags.values.get(name)?.[0];
}

function rejectPositionals(flags: ParsedFlags, command: string): void {
  if (flags.positionals.length > 0) {
    throw new Error(
      `${command} does not accept positional arguments: ${flags.positionals.join(' ')}`,
    );
  }
}

async function readTomlFile(path: string): Promise<Record<string, unknown>> {
  const source = await readFile(path, 'utf8');
  try {
    return parse(source) as Record<string, unknown>;
  } catch (error) {
    throw new Error(
      `Could not parse ${path}: ${error instanceof Error ? error.message : String(error)}`,
      { cause: error },
    );
  }
}

function writeReport(report: unknown, ok: boolean): number {
  process.stdout.write(JSON.stringify(report, null, 2) + '\n');
  return ok ? 0 : 1;
}

async function runFeeBump(args: string[]): Promise<number> {
  const flags = parseFlags(
    args,
    new Set(['--xdr', '--max-fee-xlm', '--toml', '--network-passphrase', '--sponsor', '--signer']),
  );
  rejectPositionals(flags, 'audit-feebump');
  const envelopeXdr = one(flags, '--xdr');
  if (!envelopeXdr) throw new Error('audit-feebump requires --xdr <envelope_xdr>.');
  const tomlPath = one(flags, '--toml');
  const toml = tomlPath ? await readTomlFile(tomlPath) : undefined;
  const sponsors = flags.values.get('--sponsor');
  const signerKeys = flags.values.get('--signer');
  const passphrase =
    one(flags, '--network-passphrase') ??
    (toml && typeof toml.NETWORK_PASSPHRASE === 'string' ? toml.NETWORK_PASSPHRASE : undefined);
  const maxFeeXlm = one(flags, '--max-fee-xlm');
  const result = new FeeBumpEnvelopeAuditor().audit(envelopeXdr, {
    ...(passphrase !== undefined ? { networkPassphrase: passphrase } : {}),
    ...(maxFeeXlm !== undefined ? { maxFeeXlm } : {}),
    ...(toml !== undefined ? { toml } : {}),
    ...(sponsors !== undefined ? { sponsorAccounts: sponsors } : {}),
    ...(signerKeys !== undefined ? { signerKeys } : {}),
  });
  return writeReport(result, result.ok);
}

async function runOrderbook(args: string[]): Promise<number> {
  const flags = parseFlags(args, new Set(['--domain', '--quote', '--toml', '--horizon-url']));
  rejectPositionals(flags, 'audit-orderbook');
  const domain = one(flags, '--domain');
  const tomlPath = one(flags, '--toml');
  if (!domain && !tomlPath) {
    throw new Error('audit-orderbook requires --domain <domain> (or --toml <stellar.toml>).');
  }

  let doc: Record<string, unknown>;
  if (tomlPath) {
    doc = await readTomlFile(tomlPath);
  } else {
    const host = (domain as string).replace(/^https?:\/\//, '').replace(/\/.*$/, '');
    const url = `https://${host}/.well-known/stellar.toml`;
    const response = await fetch(url);
    if (!response.ok) {
      throw new Error(`${url} returned HTTP ${response.status}.`);
    }
    try {
      doc = parse(await response.text()) as Record<string, unknown>;
    } catch (error) {
      throw new Error(
        `Could not parse ${url}: ${error instanceof Error ? error.message : String(error)}`,
        { cause: error },
      );
    }
  }

  const quote = one(flags, '--quote');
  const horizonUrl = one(flags, '--horizon-url');
  const report = await auditOrderbook(doc, {
    ...(quote !== undefined ? { quote } : {}),
    ...(horizonUrl !== undefined ? { horizonUrl } : {}),
  });
  return writeReport(report, report.ok);
}

async function runHorizonAsync(args: string[]): Promise<number> {
  const flags = parseFlags(args, new Set(['--horizon-url', '--result-xdr']));
  rejectPositionals(flags, 'audit-horizon-async');
  const horizonUrl = one(flags, '--horizon-url');
  const resultXdr = one(flags, '--result-xdr');
  if (!horizonUrl && !resultXdr) {
    throw new Error('audit-horizon-async requires --horizon-url <url> and/or --result-xdr <b64>.');
  }
  const verifier = new AsyncTxSubmissionVerifier();
  const support = horizonUrl ? await verifier.checkHorizonSupport(horizonUrl) : undefined;
  const result = resultXdr ? verifier.decodeResultXdr(resultXdr) : undefined;
  const ok = (support ? support.supported : true) && (result ? result.successful : true);
  return writeReport({ ok, ...(support ? { support } : {}), ...(result ? { result } : {}) }, ok);
}

async function runCoreCfg(args: string[]): Promise<number> {
  const flags = parseFlags(args, new Set(['--core-cfg', '--toml']), new Set(['--production']));
  rejectPositionals(flags, 'audit-core-cfg');
  const coreCfgPath = one(flags, '--core-cfg');
  const tomlPath = one(flags, '--toml');
  if (!coreCfgPath || !tomlPath) {
    throw new Error('audit-core-cfg requires --core-cfg <path> and --toml <path>.');
  }
  const [coreSource, tomlSource] = await Promise.all([
    readFile(coreCfgPath, 'utf8'),
    readFile(tomlPath, 'utf8'),
  ]);
  const report = new StellarCoreConfigAuditor().audit(coreSource, tomlSource, {
    production: flags.booleans.has('--production'),
  });
  return writeReport(report, report.ok);
}

async function runPathPayment(args: string[]): Promise<number> {
  const flags = parseFlags(args, new Set(['--xdr', '--toml', '--snapshots', '--trusted-asset']));
  rejectPositionals(flags, 'audit-path-payment');
  const envelopeXdr = one(flags, '--xdr');
  if (!envelopeXdr) throw new Error('audit-path-payment requires --xdr <envelope_xdr>.');
  const tomlPath = one(flags, '--toml');
  const toml = tomlPath ? await readTomlFile(tomlPath) : undefined;
  const snapshotsPath = one(flags, '--snapshots');
  const snapshots = snapshotsPath
    ? (JSON.parse(await readFile(snapshotsPath, 'utf8')) as PathPaymentSimulationInput)
    : undefined;
  const trustedAssets = flags.values.get('--trusted-asset');
  const report = new PathPaymentOpVerifier().audit(envelopeXdr, {
    ...(toml !== undefined ? { toml } : {}),
    ...(trustedAssets !== undefined ? { trustedAssets } : {}),
    ...(snapshots !== undefined ? { snapshots } : {}),
  });
  return writeReport(report, report.ok);
}

/** Runs an audit subcommand and returns the process exit code. */
export async function runAuditCommand(argv: string[]): Promise<number> {
  const [command, ...args] = argv;
  try {
    switch (command) {
      case 'audit-feebump':
        return await runFeeBump(args);
      case 'audit-orderbook':
        return await runOrderbook(args);
      case 'audit-horizon-async':
        return await runHorizonAsync(args);
      case 'audit-core-cfg':
        return await runCoreCfg(args);
      case 'audit-path-payment':
        return await runPathPayment(args);
      default:
        throw new Error(`Unknown audit command "${String(command)}".`);
    }
  } catch (error) {
    process.stderr.write(`${error instanceof Error ? error.message : String(error)}\n`);
    return 2;
  }
}

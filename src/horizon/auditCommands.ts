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
import { ClaimPredicateSolver } from '../classic/claimPredicateSolver.js';
import { AmmLiquidityPoolAuditor } from '../classic/ammPoolAuditor.js';
import { SdexOfferValidator, parseEnvelopeOffers } from '../classic/sdexOfferValidator.js';
import { decimalToStroops } from '../classic/horizonClient.js';

export const AUDIT_COMMANDS = new Set([
  'audit-feebump',
  'audit-orderbook',
  'audit-horizon-async',
  'audit-core-cfg',
  'audit-path-payment',
  'audit-claimables',
  'audit-amm-pools',
  'audit-sdex-offers',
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

/** Reads a stellar.toml from disk when a path is given, otherwise from the domain. */
async function loadToml(
  domain: string | undefined,
  tomlPath: string | undefined,
): Promise<Record<string, unknown>> {
  if (tomlPath) return readTomlFile(tomlPath);
  const host = (domain as string).replace(/^https?:\/\//, '').replace(/\/.*$/, '');
  const url = `https://${host}/.well-known/stellar.toml`;
  const response = await fetch(url);
  if (!response.ok) {
    throw new Error(`${url} returned HTTP ${response.status}.`);
  }
  try {
    return parse(await response.text()) as Record<string, unknown>;
  } catch (error) {
    throw new Error(
      `Could not parse ${url}: ${error instanceof Error ? error.message : String(error)}`,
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

  const doc = await loadToml(domain, tomlPath);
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

async function runClaimables(args: string[]): Promise<number> {
  const flags = parseFlags(
    args,
    new Set(['--xdr', '--sponsor', '--toml', '--domain', '--horizon-url']),
  );
  rejectPositionals(flags, 'audit-claimables');
  const predicateXdr = one(flags, '--xdr');
  const domain = one(flags, '--domain');
  const tomlPath = one(flags, '--toml');
  const sponsors = flags.values.get('--sponsor') ?? [];
  if (!predicateXdr && sponsors.length === 0 && !domain && !tomlPath) {
    throw new Error(
      'audit-claimables requires --xdr <predicate_xdr>, --sponsor <account>, --toml or --domain.',
    );
  }
  const toml = domain || tomlPath ? await loadToml(domain, tomlPath) : {};
  const declared = Array.isArray(toml.ACCOUNTS)
    ? toml.ACCOUNTS.filter((account): account is string => typeof account === 'string')
    : [];
  const solver = new ClaimPredicateSolver();
  const predicate = predicateXdr ? solver.audit(predicateXdr) : undefined;
  // An explicit --sponsor narrows the crawl; declared accounts still count as reclaimers.
  const targets = sponsors.length > 0 ? sponsors : declared;
  if (!predicate && targets.length === 0) throw new Error('stellar.toml declares no ACCOUNTS.');
  const horizonUrl = one(flags, '--horizon-url');
  const balances =
    targets.length > 0
      ? await solver.auditSponsors(targets, {
          anchorAccounts: declared,
          ...(horizonUrl !== undefined ? { horizonUrl } : {}),
        })
      : undefined;
  const ok = (predicate?.ok ?? true) && (balances?.ok ?? true);
  return writeReport(
    { ok, ...(predicate ? { predicate } : {}), ...(balances ? { balances } : {}) },
    ok,
  );
}

async function runAmmPools(args: string[]): Promise<number> {
  const flags = parseFlags(args, new Set(['--domain', '--toml', '--horizon-url', '--usd-price']));
  rejectPositionals(flags, 'audit-amm-pools');
  const domain = one(flags, '--domain');
  const tomlPath = one(flags, '--toml');
  if (!domain && !tomlPath) {
    throw new Error('audit-amm-pools requires --domain <domain> (or --toml <stellar.toml>).');
  }
  const usdPrices: Record<string, string> = {};
  for (const entry of flags.values.get('--usd-price') ?? []) {
    const [asset, price, ...rest] = entry.split('=');
    if (!asset || !price || rest.length > 0) {
      throw new Error('--usd-price expects <native|CODE:ISSUER>=<price>.');
    }
    usdPrices[asset] = price;
  }
  const horizonUrl = one(flags, '--horizon-url');
  const report = await new AmmLiquidityPoolAuditor({
    usdPrices,
    ...(horizonUrl !== undefined ? { horizonUrl } : {}),
  }).audit(await loadToml(domain, tomlPath));
  return writeReport(report, report.ok);
}

function wholeNumber(flags: ParsedFlags, name: string): number | undefined {
  const value = one(flags, name);
  if (value === undefined) return undefined;
  if (!/^\d{1,9}$/.test(value)) throw new Error(`${name} expects a whole number.`);
  return Number(value);
}

async function runSdexOffers(args: string[]): Promise<number> {
  const flags = parseFlags(
    args,
    new Set([
      '--account',
      '--xdr',
      '--max-spread-bps',
      '--min-amount',
      '--max-age-hours',
      '--horizon-url',
    ]),
  );
  rejectPositionals(flags, 'audit-sdex-offers');
  const account = one(flags, '--account');
  const envelopeXdr = one(flags, '--xdr');
  if (!account && !envelopeXdr) {
    throw new Error('audit-sdex-offers requires --account <pubkey> and/or --xdr <envelope_xdr>.');
  }
  const maxSpreadBps = wholeNumber(flags, '--max-spread-bps');
  const maxAgeHours = wholeNumber(flags, '--max-age-hours');
  const minAmount = one(flags, '--min-amount');
  const horizonUrl = one(flags, '--horizon-url');
  const validator = new SdexOfferValidator({
    ...(maxSpreadBps !== undefined ? { maxSpreadBps } : {}),
    ...(maxAgeHours !== undefined ? { maxAgeSeconds: maxAgeHours * 3600 } : {}),
    ...(minAmount !== undefined ? { minAmount: decimalToStroops(minAmount) } : {}),
  });
  const report = account
    ? await validator.auditAccount(account, {
        ...(envelopeXdr !== undefined ? { envelopeXdr } : {}),
        ...(horizonUrl !== undefined ? { horizonUrl } : {}),
      })
    : validator.validate(parseEnvelopeOffers(envelopeXdr as string));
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
      case 'audit-claimables':
        return await runClaimables(args);
      case 'audit-amm-pools':
        return await runAmmPools(args);
      case 'audit-sdex-offers':
        return await runSdexOffers(args);
      default:
        throw new Error(`Unknown audit command "${String(command)}".`);
    }
  } catch (error) {
    process.stderr.write(`${error instanceof Error ? error.message : String(error)}\n`);
    return 2;
  }
}

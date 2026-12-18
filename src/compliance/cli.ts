import { readFile, writeFile } from 'node:fs/promises';
import { parse as parseToml } from 'smol-toml';
import { DataResidencyAuditor } from './dataResidencyAuditor.js';
import { FeeBoundaryAnalyzer } from './feeBoundaryAnalyzer.js';
import { IbanBicValidator } from './ibanBicValidator.js';
import { JurisdictionPolicyValidator } from './jurisdictionValidator.js';
import { MerkleSumLiabilityEngine } from './merkleSumEngine.js';
import type { LiabilityReserveTotal } from './merkleSumEngine.js';
import { RedemptionSlaCalendarValidator } from './redemptionCalendarValidator.js';
import { SanctionsRefreshCadenceChecker } from './sanctionsCadenceChecker.js';
import { LOT_METHODS, TaxReconciliationValidator } from './taxReconciliationValidator.js';
import type { LotMethod } from './taxReconciliationValidator.js';
import { record, text, timestamp } from './common.js';

export const COMPLIANCE_COMMANDS = new Set([
  'audit-data-residency',
  'verify-redemption-sla',
  'audit-sanctions-cadence',
  'verify-jurisdictions',
  'audit-fee-bounds',
  'verify-bank-id',
  'audit-tax-export',
  'pol',
]);
export const COMPLIANCE_USAGE = `COMPLIANCE COMMANDS (JSON output; opt-in)
  audit-data-residency --domain <domain> [--geoip <ip-country-map.json>]
                       Or --file <stellar.toml>; optional --aml-minimum <P5Y>
  verify-redemption-sla --file <schedule.json> [--at <ISO timestamp>]
  audit-sanctions-cadence --file <policy.json> [--at <ISO timestamp>]
                         [--max-refresh-hours <hours>]
  verify-jurisdictions --file <config.json> [--strict]
  audit-fee-bounds --file <info.json>
  verify-bank-id [--iban <iban>] [--bic <bic>] [--schema <schema.json>]
  audit-tax-export --file <ledger.json|ledger.csv> [--method FIFO|LIFO|HIFO|SPEC_ID]
                   [--toml <stellar.toml>]
  pol build --liabilities <file.json> --signing-key <ed25519-private.pem> [--out <file>]
  pol verify --receipt <receipt.json> --public-key <trusted-public.pem>
             --reserves <independent-totals.json>
`;

function flags(
  argv: string[],
  allowed: readonly string[],
  booleanAllowed: readonly string[] = [],
): Map<string, string> {
  const result = new Map<string, string>();
  for (let i = 0; i < argv.length; i++) {
    const name = argv[i]!;
    if (booleanAllowed.includes(name)) {
      if (result.has(name)) throw new Error(`Duplicate option ${name}`);
      result.set(name, 'true');
      continue;
    }
    if (!allowed.includes(name)) throw new Error(`Unknown option "${name}"`);
    const value = argv[++i];
    if (!value || value.startsWith('--')) throw new Error(`${name} requires a value`);
    if (result.has(name)) throw new Error(`Duplicate option ${name}`);
    result.set(name, value);
  }
  return result;
}
function required(args: Map<string, string>, name: string): string {
  const value = args.get(name);
  if (!value) throw new Error(`Provide ${name}`);
  return value;
}
async function jsonFile(path: string): Promise<unknown> {
  return JSON.parse(await readFile(path, 'utf8')) as unknown;
}
function output(value: unknown): void {
  process.stdout.write(JSON.stringify(value, null, 2) + '\n');
}

export async function runComplianceCommand(command: string, argv: string[]): Promise<number> {
  if (argv.includes('--help')) {
    process.stdout.write(COMPLIANCE_USAGE);
    return 0;
  }
  if (command === 'pol') {
    const [action, ...rest] = argv;
    const engine = new MerkleSumLiabilityEngine();
    if (action === 'build') {
      const args = flags(rest, ['--liabilities', '--signing-key', '--out']);
      const leaves = await jsonFile(required(args, '--liabilities'));
      const key = await readFile(required(args, '--signing-key'), 'utf8');
      const bundle = engine.build(leaves, key);
      const destination = args.get('--out');
      // The output bundle has no signing secret. Avoid replacing existing receipt bundles.
      if (destination)
        await writeFile(destination, JSON.stringify(bundle, null, 2) + '\n', {
          flag: 'wx',
          mode: 0o600,
        });
      else output(bundle);
      return 0;
    }
    if (action === 'verify') {
      const args = flags(rest, ['--receipt', '--public-key', '--reserves']);
      const receipt = await jsonFile(required(args, '--receipt'));
      const key = await readFile(required(args, '--public-key'), 'utf8');
      const raw = await jsonFile(required(args, '--reserves'));
      if (!Array.isArray(raw)) throw new Error('Reserve evidence must be an array of totals');
      const reserves: LiabilityReserveTotal[] = raw.map((value): LiabilityReserveTotal => {
        const item = record(value);
        if (item.source !== 'bank' && item.source !== 'horizon')
          throw new Error('Reserve source must be bank or horizon');
        if (item.amount !== undefined) {
          if (item.source !== 'horizon' || item.totalStroops !== undefined)
            throw new Error('Decimal amount requires Horizon evidence without totalStroops');
          return { source: 'horizon', assetCode: text(item.assetCode), amount: text(item.amount) };
        }
        return {
          source: item.source,
          assetCode: text(item.assetCode),
          totalStroops: text(item.totalStroops),
        };
      });
      const result = engine.verify(receipt, { trustedPublicKey: key, reserves });
      output(result);
      return result.ok ? 0 : 1;
    }
    throw new Error('Use pol build or pol verify; see pol --help');
  }
  if (command === 'verify-redemption-sla') {
    const args = flags(argv, ['--file', '--at']);
    const input = await jsonFile(required(args, '--file'));
    const validator = new RedemptionSlaCalendarValidator();
    const at = args.get('--at') ?? new Date().toISOString();
    const result = validator.validate(input, at);
    const settlementEta = result.ok ? validator.settlementEta(input, at) : null;
    output({ ...result, at, settlementEta });
    return result.ok && result.findings.length === 0 ? 0 : 1;
  }
  if (command === 'audit-sanctions-cadence') {
    const args = flags(argv, ['--file', '--at', '--max-refresh-hours']);
    const at = args.get('--at');
    const now = at === undefined ? undefined : timestamp(at);
    const maximum = args.get('--max-refresh-hours');
    const checker = new SanctionsRefreshCadenceChecker({
      now: now === undefined ? undefined : () => now,
      maximumRefreshSeconds: maximum === undefined ? undefined : Number(maximum) * 3600,
    });
    const result = checker.check(await jsonFile(required(args, '--file')));
    output(result);
    return result.ok ? 0 : 1;
  }
  if (command === 'audit-data-residency') {
    const args = flags(argv, ['--domain', '--file', '--geoip', '--aml-minimum', '--at']);
    const domain = args.get('--domain'),
      file = args.get('--file');
    if ((domain === undefined) === (file === undefined))
      throw new Error('Provide exactly one of --domain or --file');
    let source: string;
    if (domain !== undefined) {
      const url = new URL(`https://${domain}`);
      if (
        url.host !== domain ||
        url.username ||
        url.password ||
        url.pathname !== '/' ||
        url.search ||
        url.hash
      )
        throw new Error('--domain must be a bare hostname');
      url.pathname = '/.well-known/stellar.toml';
      const response = await fetch(url, { redirect: 'error', signal: AbortSignal.timeout(5000) });
      if (!response.ok) throw new Error(`stellar.toml returned HTTP ${response.status}`);
      source = await response.text();
      if (Buffer.byteLength(source, 'utf8') > 102400)
        throw new Error('stellar.toml exceeds the SEP-1 size limit');
    } else source = await readFile(file!, 'utf8');
    const geoFile = args.get('--geoip');
    const mapping = geoFile === undefined ? undefined : record(await jsonFile(geoFile));
    const at = args.get('--at');
    const now = at === undefined ? undefined : timestamp(at);
    const auditor = new DataResidencyAuditor({
      now: now === undefined ? undefined : () => now,
      amlMinimumRetention: args.get('--aml-minimum'),
      geoLookup:
        mapping === undefined
          ? undefined
          : async (ip) => (typeof mapping[ip] === 'string' ? mapping[ip] : null),
    });
    const result = await auditor.audit(parseToml(source));
    output(result);
    return result.ok ? 0 : 1;
  }
  if (command === 'verify-jurisdictions') {
    const args = flags(argv, ['--file'], ['--strict']);
    const input = await jsonFile(required(args, '--file'));
    const validator = new JurisdictionPolicyValidator({
      strictCompliance: args.has('--strict'),
    });
    const result = validator.validate(input);
    output(result);
    return result.ok ? 0 : 1;
  }
  if (command === 'audit-fee-bounds') {
    const args = flags(argv, ['--file']);
    const filePath = required(args, '--file');
    const rawText = await readFile(filePath, 'utf8');
    const input: unknown = filePath.toLowerCase().endsWith('.toml')
      ? parseToml(rawText)
      : (JSON.parse(rawText) as unknown);
    const analyzer = new FeeBoundaryAnalyzer();
    const result = analyzer.analyze(input);
    output(result);
    return result.ok ? 0 : 1;
  }
  if (command === 'verify-bank-id') {
    const args = flags(argv, ['--iban', '--bic', '--schema']);
    const iban = args.get('--iban');
    const bic = args.get('--bic');
    const schemaPath = args.get('--schema');
    if (iban === undefined && bic === undefined && schemaPath === undefined) {
      throw new Error('Provide at least one of --iban, --bic, or --schema');
    }
    const validator = new IbanBicValidator();
    const ibanResult = iban !== undefined ? validator.validateIban(iban) : undefined;
    const bicResult = bic !== undefined ? validator.validateBic(bic) : undefined;
    const schemaResult =
      schemaPath !== undefined
        ? validator.auditWithdrawalSchema(await jsonFile(schemaPath))
        : undefined;
    const ok = (ibanResult?.ok ?? true) && (bicResult?.ok ?? true) && (schemaResult?.ok ?? true);
    output({
      ok,
      ...(ibanResult ? { iban: ibanResult } : {}),
      ...(bicResult ? { bic: bicResult } : {}),
      ...(schemaResult ? { schema: schemaResult } : {}),
    });
    return ok ? 0 : 1;
  }
  if (command === 'audit-tax-export') {
    const args = flags(argv, ['--file', '--method', '--toml']);
    const filePath = required(args, '--file');
    const methodRaw = (args.get('--method') ?? 'FIFO').toUpperCase();
    if (!LOT_METHODS.includes(methodRaw as LotMethod)) {
      throw new Error(`Invalid --method "${methodRaw}"; expected one of ${LOT_METHODS.join(', ')}`);
    }
    const tomlPath = args.get('--toml');
    const stellarToml =
      tomlPath !== undefined
        ? (parseToml(await readFile(tomlPath, 'utf8')) as Record<string, unknown>)
        : undefined;
    const rawText = await readFile(filePath, 'utf8');
    const input: unknown = filePath.toLowerCase().endsWith('.csv')
      ? rawText
      : (JSON.parse(rawText) as unknown);
    const validator = new TaxReconciliationValidator({
      method: methodRaw as LotMethod,
      stellarToml,
    });
    const result = validator.validate(input);
    output(result);
    return result.ok ? 0 : 1;
  }
  throw new Error(`Unknown compliance command ${command}`);
}

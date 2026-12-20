/**
 * Cross-reference compliance auditor between a Stellar Core `stellar-core.cfg`
 * and a public `stellar.toml`.
 *
 * `NODE_SEED` is redacted from the source before TOML parsing, so its value is
 * never stored in memory, returned in a report, or included in diagnostics.
 */
import { parse } from 'smol-toml';

function stripTrailingSlashes(value: string): string {
  let end = value.length;
  while (end > 0 && value[end - 1] === '/') end--;
  return value.slice(0, end);
}

function trimTrailingUrlPunctuation(value: string): string {
  let end = value.length;
  while (end > 0 && '),.;'.includes(value[end - 1] ?? '')) end--;
  return value.slice(0, end);
}

const PUBLIC_PASSPHRASE = 'Public Global Stellar Network ; September 2015';
const SECRET_KEY_PATTERN =
  /^([ \t]*(?:NODE_SEED|SECRET_KEY)[ \t]*=[ \t]*)("[^"]*"|'[^']*'|[^\s#]+)/gm;

export type CoreConfigFindingSeverity = 'error' | 'warning' | 'info';

export interface CoreConfigFinding {
  code: string;
  severity: CoreConfigFindingSeverity;
  message: string;
  remediation?: string;
}

export interface ValidatorParity {
  publicKey: string;
  cfgAlias?: string;
  tomlAlias?: string;
  cfgHost?: string;
  tomlHost?: string;
  cfgHomeDomain?: string;
  tomlHomeDomain?: string;
  presentInCfg: boolean;
  presentInToml: boolean;
}

export interface CoreConfigParityReport {
  networkPassphrase: {
    cfg?: string;
    toml?: string;
    match: boolean;
  };
  historyGetUrls: {
    cfg: string[];
    toml: string[];
    onlyInCfg: string[];
    onlyInToml: string[];
  };
  validatorBindings: ValidatorParity[];
  homeDomains: {
    cfg: string[];
    toml: string[];
    onlyInCfg: string[];
    onlyInToml: string[];
  };
}

export interface CoreConfigAuditReport {
  ok: boolean;
  secretRedacted: boolean;
  findings: CoreConfigFinding[];
  parity: CoreConfigParityReport;
}

export interface CoreConfigAuditOptions {
  /** Treat the config as production even if NETWORK_PASSPHRASE is absent. */
  production?: boolean;
}

interface CfgValidator {
  alias?: string;
  publicKey?: string;
  host?: string;
  homeDomain?: string;
  history?: string;
}

interface TomlValidator {
  alias?: string;
  publicKey?: string;
  host?: string;
  homeDomain?: string;
  history?: string;
}

function asRecord(value: unknown): Record<string, unknown> | undefined {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : undefined;
}

function asArray(value: unknown): unknown[] {
  return Array.isArray(value) ? value : [];
}

function stringOf(value: unknown): string | undefined {
  return typeof value === 'string' && value.trim() !== '' ? value.trim() : undefined;
}

/** Replaces secret values before parsing and reports whether one was found. */
export function redactCoreConfigSecrets(source: string): {
  source: string;
  redacted: boolean;
} {
  let redacted = false;
  const safe = source.replace(SECRET_KEY_PATTERN, (_match, prefix: string) => {
    redacted = true;
    return `${prefix}"REDACTED"`;
  });
  return { source: safe, redacted };
}

function sanitizeParsed(value: unknown): { value: unknown; redacted: boolean } {
  if (Array.isArray(value)) {
    let redacted = false;
    const items = value.map((item) => {
      const clean = sanitizeParsed(item);
      redacted ||= clean.redacted;
      return clean.value;
    });
    return { value: items, redacted };
  }
  const record = asRecord(value);
  if (!record) return { value, redacted: false };
  let redacted = false;
  const clean: Record<string, unknown> = {};
  for (const [key, entry] of Object.entries(record)) {
    if (/^(NODE_SEED|SECRET_KEY)$/i.test(key)) {
      redacted = true;
      clean[key] = 'REDACTED';
      continue;
    }
    const child = sanitizeParsed(entry);
    redacted ||= child.redacted;
    clean[key] = child.value;
  }
  return { value: clean, redacted };
}

function parseTomlDocument(
  source: string,
  label: string,
): { doc: Record<string, unknown>; redacted: boolean } {
  const safe =
    label === 'stellar-core.cfg' ? redactCoreConfigSecrets(source) : { source, redacted: false };
  let parsed: unknown;
  try {
    parsed = parse(safe.source);
  } catch (error) {
    throw new Error(
      `Could not parse ${label}: ${error instanceof Error ? error.message : String(error)}`,
      { cause: error },
    );
  }
  const clean = sanitizeParsed(parsed);
  return {
    doc: asRecord(clean.value) ?? {},
    redacted: safe.redacted || clean.redacted,
  };
}

function extractUrls(value: string | undefined): string[] {
  if (!value) return [];
  const matches = value.match(/https?:\/\/[^\s"'`]+/g) ?? [];
  return [
    ...new Set(
      matches.map((url) => {
        const withoutPunctuation = trimTrailingUrlPunctuation(url).replace(/\{0\}$/, '');
        return stripTrailingSlashes(withoutPunctuation);
      }),
    ),
  ];
}

function validatorsFromToml(doc: Record<string, unknown>): TomlValidator[] {
  return asArray(doc.VALIDATORS)
    .map(asRecord)
    .filter((entry): entry is Record<string, unknown> => entry !== undefined)
    .map((entry) => ({
      ...(stringOf(entry.ALIAS) !== undefined ? { alias: stringOf(entry.ALIAS) } : {}),
      ...(stringOf(entry.PUBLIC_KEY) !== undefined
        ? { publicKey: stringOf(entry.PUBLIC_KEY) }
        : {}),
      ...(stringOf(entry.HOST) !== undefined ? { host: stringOf(entry.HOST) } : {}),
      ...(stringOf(entry.HOME_DOMAIN) !== undefined
        ? { homeDomain: stringOf(entry.HOME_DOMAIN) }
        : {}),
      ...(stringOf(entry.HISTORY) !== undefined ? { history: stringOf(entry.HISTORY) } : {}),
    }));
}

function validatorsFromCfg(doc: Record<string, unknown>): CfgValidator[] {
  return asArray(doc.VALIDATORS)
    .map(asRecord)
    .filter((entry): entry is Record<string, unknown> => entry !== undefined)
    .map((entry) => ({
      ...(stringOf(entry.NAME) !== undefined
        ? { alias: stringOf(entry.NAME) }
        : stringOf(entry.ALIAS) !== undefined
          ? { alias: stringOf(entry.ALIAS) }
          : {}),
      ...(stringOf(entry.PUBLIC_KEY) !== undefined
        ? { publicKey: stringOf(entry.PUBLIC_KEY) }
        : {}),
      ...(stringOf(entry.ADDRESS) !== undefined
        ? { host: stringOf(entry.ADDRESS) }
        : stringOf(entry.HOST) !== undefined
          ? { host: stringOf(entry.HOST) }
          : {}),
      ...(stringOf(entry.HOME_DOMAIN) !== undefined
        ? { homeDomain: stringOf(entry.HOME_DOMAIN) }
        : {}),
      ...(stringOf(entry.HISTORY) !== undefined ? { history: stringOf(entry.HISTORY) } : {}),
    }));
}

function historyFromCfg(doc: Record<string, unknown>): {
  getUrls: string[];
  putCount: number;
  sectionCount: number;
} {
  const history = doc.HISTORY;
  const strings: string[] = [];
  const putCommands: string[] = [];
  let sectionCount = 0;

  if (typeof history === 'string') {
    strings.push(history);
  } else {
    const sections = asRecord(history);
    if (sections) {
      for (const section of Object.values(sections)) {
        const record = asRecord(section);
        if (!record) continue;
        sectionCount++;
        if (typeof record.get === 'string') strings.push(record.get);
        if (typeof record.put === 'string' && record.put.trim() !== '') {
          putCommands.push(record.put);
        }
      }
    }
  }
  // Some older configs place a top-level `HISTORY` string alongside sections.
  const flatGet = doc.HISTORY_GET;
  if (typeof flatGet === 'string') strings.push(flatGet);

  const getUrls = [...new Set(strings.flatMap(extractUrls))];
  return { getUrls, putCount: putCommands.length, sectionCount };
}

function homeDomainsFromCfg(doc: Record<string, unknown>): string[] {
  const domains = new Set<string>();
  for (const item of asArray(doc.HOME_DOMAINS)) {
    const record = asRecord(item);
    const domain = record ? stringOf(record.HOME_DOMAIN) : stringOf(item);
    if (domain) domains.add(domain.toLowerCase());
  }
  return [...domains].sort();
}

function homeDomainsFromToml(doc: Record<string, unknown>): string[] {
  const domains = new Set<string>();
  for (const item of asArray(doc.HOME_DOMAINS)) {
    const record = asRecord(item);
    const domain = record ? stringOf(record.HOME_DOMAIN) : stringOf(item);
    if (domain) domains.add(domain.toLowerCase());
  }
  for (const validator of validatorsFromToml(doc)) {
    if (validator.homeDomain) domains.add(validator.homeDomain.toLowerCase());
  }
  return [...domains].sort();
}

function hasQuorumSet(doc: Record<string, unknown>): boolean {
  const quorum = doc.QUORUM_SET;
  if (typeof quorum === 'string') return quorum.trim() !== '';
  if (Array.isArray(quorum)) return quorum.length > 0;
  const record = asRecord(quorum);
  return record !== undefined && Object.keys(record).length > 0;
}

function hostIdentity(host: string | undefined): string | undefined {
  if (!host) return undefined;
  return stripTrailingSlashes(host.replace(/^https?:\/\//, '')).toLowerCase();
}

function diffLines(expected: Record<string, unknown>, actual: Record<string, unknown>): string {
  const lines: string[] = [];
  for (const key of new Set([...Object.keys(expected), ...Object.keys(actual)])) {
    const left = JSON.stringify(expected[key]);
    const right = JSON.stringify(actual[key]);
    if (left === right) continue;
    if (left !== undefined) lines.push(`- ${key} = ${left}`);
    if (right !== undefined) lines.push(`+ ${key} = ${right}`);
  }
  return lines.join('\n');
}

export class StellarCoreConfigAuditor {
  /**
   * Audits a `stellar-core.cfg` source against a parsed `stellar.toml` object
   * (or a `stellar.toml` source string).
   */
  audit(
    coreCfgSource: string,
    toml: Record<string, unknown> | string,
    options: CoreConfigAuditOptions = {},
  ): CoreConfigAuditReport {
    const cfgParse = parseTomlDocument(coreCfgSource, 'stellar-core.cfg');
    const cfg = cfgParse.doc;
    const tomlParse =
      typeof toml === 'string'
        ? parseTomlDocument(toml, 'stellar.toml')
        : { doc: toml, redacted: false };
    const publicToml = tomlParse.doc;

    const findings: CoreConfigFinding[] = [];
    const add = (
      code: string,
      severity: CoreConfigFindingSeverity,
      message: string,
      remediation?: string,
    ): void => {
      findings.push({
        code,
        severity,
        message,
        ...(remediation !== undefined ? { remediation } : {}),
      });
    };

    const cfgPassphrase = stringOf(cfg.NETWORK_PASSPHRASE);
    const tomlPassphrase = stringOf(publicToml.NETWORK_PASSPHRASE);
    const passphraseMatch = cfgPassphrase === tomlPassphrase;
    if (!passphraseMatch) {
      add(
        'corecfg/network-passphrase-mismatch',
        'error',
        `NETWORK_PASSPHRASE differs: stellar-core.cfg has ${cfgPassphrase ? `"${cfgPassphrase}"` : 'no value'}, stellar.toml has ${tomlPassphrase ? `"${tomlPassphrase}"` : 'no value'}.`,
        diffLines({ NETWORK_PASSPHRASE: cfgPassphrase }, { NETWORK_PASSPHRASE: tomlPassphrase }),
      );
    }

    // Validator PUBLIC_KEY / HOST / ALIAS bindings.
    const cfgValidators = validatorsFromCfg(cfg);
    const tomlValidators = validatorsFromToml(publicToml);
    const cfgByKey = new Map<string, CfgValidator>();
    for (const validator of cfgValidators) {
      if (validator.publicKey) cfgByKey.set(validator.publicKey, validator);
    }
    const tomlByKey = new Map<string, TomlValidator>();
    for (const validator of tomlValidators) {
      if (validator.publicKey) tomlByKey.set(validator.publicKey, validator);
    }

    const bindings: ValidatorParity[] = [];
    for (const key of new Set([...cfgByKey.keys(), ...tomlByKey.keys()])) {
      const fromCfg = cfgByKey.get(key);
      const fromToml = tomlByKey.get(key);
      bindings.push({
        publicKey: key,
        ...(fromCfg?.alias !== undefined ? { cfgAlias: fromCfg.alias } : {}),
        ...(fromToml?.alias !== undefined ? { tomlAlias: fromToml.alias } : {}),
        ...(fromCfg?.host !== undefined ? { cfgHost: fromCfg.host } : {}),
        ...(fromToml?.host !== undefined ? { tomlHost: fromToml.host } : {}),
        ...(fromCfg?.homeDomain !== undefined ? { cfgHomeDomain: fromCfg.homeDomain } : {}),
        ...(fromToml?.homeDomain !== undefined ? { tomlHomeDomain: fromToml.homeDomain } : {}),
        presentInCfg: fromCfg !== undefined,
        presentInToml: fromToml !== undefined,
      });

      if (fromCfg && !fromToml) {
        add(
          'corecfg/validator-missing-in-toml',
          'error',
          `Validator ${key} is configured in stellar-core.cfg but is not declared in stellar.toml [[VALIDATORS]].`,
          [
            '[[VALIDATORS]]',
            ...(fromCfg.alias ? [`ALIAS="${fromCfg.alias}"`] : []),
            `PUBLIC_KEY="${key}"`,
            ...(fromCfg.host ? [`HOST="${fromCfg.host}"`] : []),
            ...(fromCfg.homeDomain ? [`HOME_DOMAIN="${fromCfg.homeDomain}"`] : []),
          ].join('\n'),
        );
      } else if (!fromCfg && fromToml) {
        add(
          'corecfg/validator-missing-in-core-cfg',
          'warning',
          `Validator ${key} is declared in stellar.toml [[VALIDATORS]] but is absent from stellar-core.cfg.`,
          [
            '[[VALIDATORS]]',
            ...(fromToml.alias ? [`NAME="${fromToml.alias}"`] : []),
            `PUBLIC_KEY="${key}"`,
            ...(fromToml.host ? [`ADDRESS="${fromToml.host}"`] : []),
            ...(fromToml.homeDomain ? [`HOME_DOMAIN="${fromToml.homeDomain}"`] : []),
          ].join('\n'),
        );
      } else if (fromCfg && fromToml) {
        if (fromCfg.alias && fromToml.alias && fromCfg.alias !== fromToml.alias) {
          add(
            'corecfg/validator-alias-mismatch',
            'warning',
            `Validator ${key} ALIAS differs: stellar-core.cfg NAME is "${fromCfg.alias}", stellar.toml ALIAS is "${fromToml.alias}".`,
            diffLines({ ALIAS: fromCfg.alias }, { ALIAS: fromToml.alias }),
          );
        }
        if (
          hostIdentity(fromCfg.host) &&
          hostIdentity(fromToml.host) &&
          hostIdentity(fromCfg.host) !== hostIdentity(fromToml.host)
        ) {
          add(
            'corecfg/validator-host-mismatch',
            'error',
            `Validator ${key} HOST differs: stellar-core.cfg ADDRESS is "${fromCfg.host}", stellar.toml HOST is "${fromToml.host}".`,
            diffLines({ HOST: fromCfg.host }, { HOST: fromToml.host }),
          );
        }
        if (
          (fromCfg.homeDomain ?? '').toLowerCase() !== (fromToml.homeDomain ?? '').toLowerCase() &&
          (fromCfg.homeDomain !== undefined || fromToml.homeDomain !== undefined)
        ) {
          add(
            'corecfg/validator-home-domain-mismatch',
            'error',
            `Validator ${key} HOME_DOMAIN differs: stellar-core.cfg has "${fromCfg.homeDomain ?? ''}", stellar.toml has "${fromToml.homeDomain ?? ''}".`,
            diffLines({ HOME_DOMAIN: fromCfg.homeDomain }, { HOME_DOMAIN: fromToml.homeDomain }),
          );
        }
      }
    }

    // HISTORY archive get URL parity.
    const cfgHistory = historyFromCfg(cfg);
    const tomlUrls = [
      ...new Set([
        ...tomlValidators.flatMap((validator) => extractUrls(validator.history)),
        ...extractUrls(stringOf(publicToml.HISTORY)),
      ]),
    ].sort();
    const cfgUrls = [...cfgHistory.getUrls].sort();
    const onlyInCfg = cfgUrls.filter((url) => !tomlUrls.includes(url));
    const onlyInToml = tomlUrls.filter((url) => !cfgUrls.includes(url));
    if (onlyInCfg.length > 0 || onlyInToml.length > 0) {
      const expected = tomlUrls.map((url) => `HISTORY="${url}/{0}"`).join('\n');
      const actual = cfgUrls.map((url) => `get="${url}/{0}"`).join('\n');
      add(
        'corecfg/history-url-drift',
        'error',
        `HISTORY archive get URLs differ between stellar-core.cfg and stellar.toml${onlyInCfg.length > 0 ? `; only in cfg: ${onlyInCfg.join(', ')}` : ''}${onlyInToml.length > 0 ? `; only in toml: ${onlyInToml.join(', ')}` : ''}.`,
        diffLines({ HISTORY: expected }, { HISTORY: actual }),
      );
    }

    // HOME_DOMAIN declarations parity.
    const cfgDomains = homeDomainsFromCfg(cfg);
    const tomlDomains = homeDomainsFromToml(publicToml);
    const domainsOnlyInCfg = cfgDomains.filter((domain) => !tomlDomains.includes(domain));
    const domainsOnlyInToml = tomlDomains.filter((domain) => !cfgDomains.includes(domain));
    if (domainsOnlyInCfg.length > 0 || domainsOnlyInToml.length > 0) {
      add(
        'corecfg/home-domain-drift',
        'error',
        `HOME_DOMAIN declarations differ between stellar-core.cfg and stellar.toml${domainsOnlyInCfg.length > 0 ? `; only in cfg: ${domainsOnlyInCfg.join(', ')}` : ''}${domainsOnlyInToml.length > 0 ? `; only in toml: ${domainsOnlyInToml.join(', ')}` : ''}.`,
        diffLines({ HOME_DOMAINS: tomlDomains }, { HOME_DOMAINS: cfgDomains }),
      );
    }

    // Dangerous stellar-core.cfg misconfigurations.
    const isProduction =
      options.production === true ||
      cfgPassphrase === undefined ||
      cfgPassphrase === PUBLIC_PASSPHRASE;
    if (cfg.UNSAFE_QUORUM === true && isProduction) {
      add(
        'corecfg/unsafe-quorum-production',
        'error',
        'UNSAFE_QUORUM=true is enabled on a production configuration.',
        '- UNSAFE_QUORUM=true\n+ UNSAFE_QUORUM=false (or remove the directive)\nConfigure a real QUORUM_SET before disabling safety.',
      );
    }

    const isValidator = cfg.NODE_IS_VALIDATOR === true;
    if (isValidator && !hasQuorumSet(cfg)) {
      add(
        'corecfg/validator-missing-quorum-set',
        'error',
        'NODE_IS_VALIDATOR=true is set without a configured QUORUM_SET.',
        'Add a non-empty QUORUM_SET (or [QUORUM_SET]) that includes this validator and its trusted peers.',
      );
    }

    if (isValidator && cfgHistory.putCount === 0) {
      add(
        'corecfg/full-validator-missing-history-put',
        'error',
        'NODE_IS_VALIDATOR=true but no [HISTORY.*] section defines a put command.',
        'Add a [HISTORY.<name>] section with a writable put command, for example:\n[HISTORY.local]\nget="..."\nput="cp {0} /var/lib/stellar/history/{1}"',
      );
    }

    return {
      ok: !findings.some((finding) => finding.severity === 'error'),
      secretRedacted: cfgParse.redacted || tomlParse.redacted,
      findings,
      parity: {
        networkPassphrase: {
          ...(cfgPassphrase !== undefined ? { cfg: cfgPassphrase } : {}),
          ...(tomlPassphrase !== undefined ? { toml: tomlPassphrase } : {}),
          match: passphraseMatch,
        },
        historyGetUrls: {
          cfg: cfgUrls,
          toml: tomlUrls,
          onlyInCfg,
          onlyInToml,
        },
        validatorBindings: bindings,
        homeDomains: {
          cfg: cfgDomains,
          toml: tomlDomains,
          onlyInCfg: domainsOnlyInCfg,
          onlyInToml: domainsOnlyInToml,
        },
      },
    };
  }
}

export function auditStellarCoreConfig(
  coreCfgSource: string,
  toml: Record<string, unknown> | string,
  options: CoreConfigAuditOptions = {},
): CoreConfigAuditReport {
  return new StellarCoreConfigAuditor().audit(coreCfgSource, toml, options);
}

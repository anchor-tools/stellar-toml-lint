/**
 * SEP-29 memo-required verifier (`verify-sep29 --domain <domain>`).
 *
 * An exchange or anchor that pools customer funds in one account tells each
 * deposit apart by its memo. A payment without one cannot be credited to
 * anyone. SEP-29 lets the account say so on-chain: a `config.memo_required`
 * data entry whose value is the single character `1`, which wallets read
 * before sending and use to refuse a memo-less payment.
 *
 * This reads the accounts `stellar.toml` declares (`ACCOUNTS` and each
 * currency `issuer`) from Horizon and checks that entry. SEP-6 and SEP-24
 * withdrawals are always identified by a memo, so an asset whose `/info`
 * enables withdrawal needs at least one declared account for it with the flag
 * set. `/info` does not name the receiving account itself, which is why this
 * checks the declared candidates rather than a single address.
 *
 * Muxed (`M...`) accounts are exempt. They carry the customer id in the
 * address, and SEP-29 only applies to destinations that are not muxed.
 */

import { Networks } from '@stellar/stellar-base';
import type { Diagnostic, Rule, RuleOverrides, Severity } from '../types.js';
import { isAccountId, isHttpsUrl, isMuxedAccountId, isString } from '../predicates.js';
import {
  errorMessage,
  fetchStellarToml,
  fetchWithTimeout,
  isRecord,
  severityFor,
  trimTrailingSlashes,
} from './verifierSupport.js';

const MISSING_RULE = 'sep29/memo-required-missing';
const MALFORMED_RULE = 'sep29/memo-required-malformed';
const NOT_FOUND_RULE = 'sep29/account-not-found';
const HORIZON_RULE = 'sep29/horizon-unavailable';
const INFO_RULE = 'sep29/info-unavailable';
const WITHDRAW_RULE = 'sep29/withdraw-account-unflagged';

const SPEC = 'https://github.com/stellar/stellar-protocol/blob/master/ecosystem/sep-0029.md';

/** The data entry name SEP-29 defines. */
export const MEMO_REQUIRED_KEY = 'config.memo_required';

/**
 * Horizon returns data values base64-encoded. The value `1` encodes to exactly
 * `MQ==`, so any other string is some other value: `dHJ1ZQ==` is `true`,
 * `MQo=` is `1` plus a newline.
 */
export const MEMO_REQUIRED_VALUE_BASE64 = 'MQ==';

const HORIZON_BY_PASSPHRASE: Record<string, string> = {
  [Networks.PUBLIC]: 'https://horizon.stellar.org',
  [Networks.TESTNET]: 'https://horizon-testnet.stellar.org',
  [Networks.FUTURENET]: 'https://horizon-futurenet.stellar.org',
};

/** The transfer servers whose `/info` says which assets can be withdrawn. */
const TRANSFER_SERVERS = ['TRANSFER_SERVER', 'TRANSFER_SERVER_SEP0024'] as const;

export type Sep29AccountStatus =
  'compliant' | 'missing' | 'malformed' | 'not-found' | 'unreachable' | 'exempt-muxed';

export interface Sep29AccountReport {
  account: string;
  /** Every `stellar.toml` path that declares this account. */
  paths: string[];
  status: Sep29AccountStatus;
  /** The value as Horizon returned it (base64), when the entry exists. */
  rawValue?: string;
  /** That value decoded, for showing what is wrong with it. */
  decodedValue?: string;
}

export interface Sep29WithdrawAsset {
  server: string;
  asset: string;
  /** Declared accounts that could receive this asset's withdrawals. */
  candidates: string[];
}

export interface Sep29Options {
  rules?: RuleOverrides;
  /** Horizon to read accounts from. Default: the one for `NETWORK_PASSPHRASE`. */
  horizonUrl?: string;
  /** Read SEP-6/SEP-24 `/info` and cross-check withdrawable assets. Default true. */
  checkTransferServers?: boolean;
  timeoutMs?: number;
}

export interface Sep29Result {
  diagnostics: Diagnostic[];
  accounts: Sep29AccountReport[];
  withdrawAssets: Sep29WithdrawAsset[];
  /** No error-severity diagnostic. */
  ok: boolean;
}

/** What a data value (base64, as Horizon returns it) means for SEP-29. */
export function classifyMemoRequired(value: unknown): {
  compliant: boolean;
  decoded: string;
} {
  if (!isString(value)) return { compliant: false, decoded: String(value) };
  return {
    compliant: value === MEMO_REQUIRED_VALUE_BASE64,
    decoded: Buffer.from(value, 'base64').toString('utf8'),
  };
}

/** The remediation every non-compliant account gets: the exact operation to submit. */
export function manageDataRemediation(account: string): string {
  return (
    `Submit a ManageData operation with source ${account}, name "${MEMO_REQUIRED_KEY}" and ` +
    `value "1" (JS SDK: Operation.manageData({ name: '${MEMO_REQUIRED_KEY}', value: '1' })). ` +
    'The value must be exactly the single character 1: "true", "yes" or "1" with whitespace ' +
    'are not recognised by wallets.'
  );
}

interface DeclaredAccount {
  id: string;
  path: string;
  /** Currency code, for issuers; undefined for `ACCOUNTS`. */
  code?: string;
}

/** Every G... or M... account the file declares as receiving funds. */
export function declaredSep29Accounts(doc: Record<string, unknown>): DeclaredAccount[] {
  const found: DeclaredAccount[] = [];
  const consider = (value: unknown, path: string, code?: string): void => {
    if (isAccountId(value) || isMuxedAccountId(value)) {
      found.push({ id: value as string, path, ...(code === undefined ? {} : { code }) });
    }
  };
  if (Array.isArray(doc.ACCOUNTS)) {
    doc.ACCOUNTS.forEach((value, i) => consider(value, `ACCOUNTS[${i}]`));
  }
  if (Array.isArray(doc.CURRENCIES)) {
    doc.CURRENCIES.forEach((currency, i) => {
      if (!isRecord(currency)) return;
      const code = isString(currency.code) ? currency.code : undefined;
      consider(currency.issuer, `CURRENCIES[${i}].issuer`, code);
    });
  }
  return found;
}

/** Asset codes whose `/info` withdraw entry is enabled. */
export function withdrawableAssets(info: unknown): string[] {
  if (!isRecord(info) || !isRecord(info.withdraw)) return [];
  return Object.entries(info.withdraw)
    .filter(([, entry]) => isRecord(entry) && entry.enabled === true)
    .map(([code]) => code);
}

export class Sep29MemoRequiredVerifier {
  constructor(
    private readonly fetchImpl: typeof fetch = fetch,
    private readonly options: Sep29Options = {},
  ) {}

  async verify(doc: Record<string, unknown>): Promise<Sep29Result> {
    const diagnostics: Diagnostic[] = [];
    const push = (
      rule: string,
      fallback: Severity,
      message: string,
      path: string,
      suggestion: string,
    ): void => {
      const severity = severityFor(rule, fallback, this.options.rules);
      if (severity === undefined) return;
      diagnostics.push({
        rule,
        severity,
        category: 'network',
        message,
        path,
        helpUri: SPEC,
        suggestion,
      });
    };
    const finish = (
      accounts: Sep29AccountReport[],
      withdrawAssets: Sep29WithdrawAsset[],
    ): Sep29Result => ({
      diagnostics,
      accounts,
      withdrawAssets,
      ok: diagnostics.every((d) => d.severity !== 'error'),
    });

    const declared = declaredSep29Accounts(doc);
    const byId = new Map<string, Sep29AccountReport>();
    for (const { id, path } of declared) {
      const known = byId.get(id);
      if (known) known.paths.push(path);
      else {
        // Muxed accounts are never queried; every other account gets a real
        // status from Horizon, or stays unreachable if it could not be read.
        const status = isMuxedAccountId(id) ? 'exempt-muxed' : 'unreachable';
        byId.set(id, { account: id, paths: [path], status });
      }
    }

    const passphrase = doc.NETWORK_PASSPHRASE;
    const horizon =
      this.options.horizonUrl ??
      (passphrase === undefined
        ? HORIZON_BY_PASSPHRASE[Networks.PUBLIC]
        : HORIZON_BY_PASSPHRASE[String(passphrase)]);
    const reports = [...byId.values()];
    if (horizon === undefined) {
      push(
        HORIZON_RULE,
        'warning',
        'NETWORK_PASSPHRASE names a network with no known Horizon, so no account was checked',
        'NETWORK_PASSPHRASE',
        'Pass --horizon <url> for this network.',
      );
      return finish(reports, []);
    }

    for (const report of reports) {
      if (isMuxedAccountId(report.account)) continue;
      await this.checkAccount(trimTrailingSlashes(horizon), report, push);
    }

    const withdrawAssets =
      this.options.checkTransferServers === false
        ? []
        : await this.withdrawAssetsOf(doc, declared, push);
    for (const asset of withdrawAssets) {
      const statuses = asset.candidates.map((id) => (byId.get(id) as Sep29AccountReport).status);
      // A muxed candidate needs no memo, so it satisfies the requirement too.
      if (statuses.some((s) => s === 'compliant' || s === 'exempt-muxed')) continue;
      // Horizon could not say; the unreachable warning already covers it.
      if (statuses.includes('unreachable')) continue;
      if (asset.candidates.length === 0) {
        push(
          WITHDRAW_RULE,
          'warning',
          `${asset.server} enables ${asset.asset} withdrawals, but stellar.toml declares no account that could receive them`,
          asset.server,
          `List the account that receives ${asset.asset} withdrawals in ACCOUNTS and set ${MEMO_REQUIRED_KEY} on it.`,
        );
        continue;
      }
      push(
        WITHDRAW_RULE,
        'error',
        `${asset.server} enables ${asset.asset} withdrawals, which are identified by memo, but none of ${asset.candidates.join(', ')} sets ${MEMO_REQUIRED_KEY}`,
        asset.server,
        manageDataRemediation(asset.candidates[0] as string),
      );
    }
    return finish(reports, withdrawAssets);
  }

  private async checkAccount(
    horizon: string,
    report: Sep29AccountReport,
    push: (rule: string, fallback: Severity, message: string, path: string, s: string) => void,
  ): Promise<void> {
    const path = report.paths[0] as string;
    let data: unknown;
    try {
      const res = await fetchWithTimeout(
        this.fetchImpl,
        `${horizon}/accounts/${report.account}`,
        {},
        this.options.timeoutMs,
      );
      if (res.status === 404) {
        report.status = 'not-found';
        push(
          NOT_FOUND_RULE,
          'warning',
          `${report.account} does not exist on the network, so it cannot carry ${MEMO_REQUIRED_KEY}`,
          path,
          'Fund the account, then set the flag. Until then a payment to it fails rather than losing its memo.',
        );
        return;
      }
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const body: unknown = await res.json();
      if (!isRecord(body)) throw new Error('response is not an account');
      data = body.data;
    } catch (error) {
      report.status = 'unreachable';
      push(
        HORIZON_RULE,
        'warning',
        `Could not read ${report.account} from Horizon (${errorMessage(error)})`,
        path,
        'Retry, or pass --horizon <url> for a Horizon that serves this network.',
      );
      return;
    }

    const raw = isRecord(data) ? data[MEMO_REQUIRED_KEY] : undefined;
    if (raw === undefined) {
      report.status = 'missing';
      push(
        MISSING_RULE,
        'warning',
        `${report.account} has no ${MEMO_REQUIRED_KEY} entry, so wallets will not stop a payment sent without a memo`,
        path,
        manageDataRemediation(report.account),
      );
      return;
    }
    const { compliant, decoded } = classifyMemoRequired(raw);
    report.rawValue = String(raw);
    report.decodedValue = decoded;
    if (compliant) {
      report.status = 'compliant';
      return;
    }
    report.status = 'malformed';
    push(
      MALFORMED_RULE,
      'error',
      `${report.account} sets ${MEMO_REQUIRED_KEY} to ${JSON.stringify(decoded)} (base64 ${String(raw)}); SEP-29 only recognises "1"`,
      path,
      manageDataRemediation(report.account),
    );
  }

  private async withdrawAssetsOf(
    doc: Record<string, unknown>,
    declared: DeclaredAccount[],
    push: (rule: string, fallback: Severity, message: string, path: string, s: string) => void,
  ): Promise<Sep29WithdrawAsset[]> {
    const general = declared.filter((a) => a.code === undefined).map((a) => a.id);
    const assets: Sep29WithdrawAsset[] = [];
    for (const key of TRANSFER_SERVERS) {
      const server = doc[key];
      if (!isString(server) || !isHttpsUrl(server)) continue;
      let info: unknown;
      try {
        const res = await fetchWithTimeout(
          this.fetchImpl,
          `${trimTrailingSlashes(server)}/info`,
          {},
          this.options.timeoutMs,
        );
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        info = await res.json();
      } catch (error) {
        push(
          INFO_RULE,
          'warning',
          `Could not read ${key} /info (${errorMessage(error)}), so withdrawal accounts were not cross-checked`,
          key,
          'Make sure GET /info answers without authentication, as SEP-6 and SEP-24 require.',
        );
        continue;
      }
      for (const asset of withdrawableAssets(info)) {
        const issuers = declared.filter((a) => a.code === asset).map((a) => a.id);
        assets.push({ server: key, asset, candidates: [...new Set([...general, ...issuers])] });
      }
    }
    return assets;
  }
}

/** Verifies the accounts in an already-parsed `stellar.toml`. */
export async function verifySep29MemoRequired(
  doc: Record<string, unknown>,
  fetchImpl: typeof fetch = fetch,
  options: Sep29Options = {},
): Promise<Sep29Result> {
  return new Sep29MemoRequiredVerifier(fetchImpl, options).verify(doc);
}

/** Fetches `https://<domain>/.well-known/stellar.toml`, then verifies it. */
export async function verifySep29Domain(
  domain: string,
  fetchImpl: typeof fetch = fetch,
  options: Sep29Options = {},
): Promise<Sep29Result> {
  const doc = await fetchStellarToml(domain, fetchImpl, options.timeoutMs);
  return verifySep29MemoRequired(doc, fetchImpl, options);
}

const LABELS: Record<Sep29AccountStatus, string> = {
  compliant: 'memo required (MQ==)',
  missing: `no ${MEMO_REQUIRED_KEY} entry`,
  malformed: 'wrong value',
  'not-found': 'account not found',
  unreachable: 'not checked (Horizon unreachable)',
  'exempt-muxed': 'muxed account, exempt',
};

/** Plain-text report for the CLI. */
export function renderSep29Report(result: Sep29Result): string {
  const lines = ['SEP-29 memo-required check', ''];
  if (result.accounts.length === 0) lines.push('  No accounts declared in stellar.toml.');
  for (const a of result.accounts) {
    const value = a.status === 'malformed' ? ` ${JSON.stringify(a.decodedValue)}` : '';
    lines.push(`  ${a.account}  ${LABELS[a.status]}${value}  (${a.paths.join(', ')})`);
  }
  for (const w of result.withdrawAssets) {
    lines.push(`  ${w.server} withdraws ${w.asset}`);
  }
  for (const d of result.diagnostics) {
    lines.push('', `${d.severity}  ${d.message}  [${d.rule}]`, `  ${d.suggestion ?? ''}`);
  }
  lines.push('', result.ok ? 'OK' : 'FAILED');
  return `${lines.join('\n')}\n`;
}

const def = (id: string, description: string): Rule => ({
  id,
  category: 'network',
  severity: 'warning',
  description,
  run() {},
});

export const sep29Rules: Rule[] = [
  def(MISSING_RULE, 'Declared receiving accounts should set config.memo_required (SEP-29)'),
  def(MALFORMED_RULE, 'config.memo_required must be exactly "1"; anything else is ignored'),
  def(NOT_FOUND_RULE, 'A declared account should exist on the network'),
  def(HORIZON_RULE, 'Declared accounts must be readable from Horizon'),
  def(INFO_RULE, 'SEP-6/SEP-24 /info must be readable to cross-check withdrawal accounts'),
  def(WITHDRAW_RULE, 'An asset with withdrawals enabled needs a declared account with SEP-29 set'),
];

export const sep29RuleIds: readonly string[] = sep29Rules.map((r) => r.id);

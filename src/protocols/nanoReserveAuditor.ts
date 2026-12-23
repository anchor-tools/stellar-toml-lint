/**
 * Nano custodial reserve balance auditor.
 *
 * Runs under opt-in `--audit-xno-reserves`; balance and supply lookups only
 * run with `--check-network`.
 *
 * Anchors issuing wrapped XNO list their custody accounts in a currency's
 * SEP-1 `collateral_addresses`. Nano has no UTXOs: each account has one
 * confirmed balance in raw, and 1 XNO = 10^30 raw. The confirmed total is
 * reconciled against the asset's supply on Stellar with exact integer math:
 * 1 stroop = 10^-7 units, so one stroop of wrapped XNO needs 10^23 raw.
 *
 * Balance and supply sources are injected; the defaults use a Nano node RPC
 * `account_balance` call and the issuer's Horizon `/assets` record.
 */

import type { Diagnostic, Rule, RuleOverrides } from '../types.js';
import { isAccountId, isHttpsUrl, isString } from '../predicates.js';
import {
  errorMessage,
  fetchWithTimeout,
  isRecord,
  severityFor,
  toScaled,
  trimTrailingSlashes,
} from './verifierSupport.js';

const ADDRESS_RULE = 'nanoreserve/invalid-address';
const NO_ADDRESSES_RULE = 'nanoreserve/no-reserve-addresses';
const DEFICIT_RULE = 'nanoreserve/reserve-deficit';
const LOOKUP_RULE = 'nanoreserve/lookup-failed';

const SPEC = 'https://github.com/stellar/stellar-protocol/blob/master/ecosystem/sep-0001.md';
/** Raw units per stroop of a 7-decimal Stellar asset tracking XNO 1:1. */
export const RAW_PER_STROOP = 10n ** 23n;
/** Raw units per whole XNO. */
export const RAW_PER_XNO = 10n ** 30n;
const ALPHABET = '13456789abcdefghijkmnopqrstuwxyz';
const IV = [
  0x6a09e667f3bcc908n,
  0xbb67ae8584caa73bn,
  0x3c6ef372fe94f82bn,
  0xa54ff53a5f1d36f1n,
  0x510e527fade682d1n,
  0x9b05688c2b3e6c1fn,
  0x1f83d9abfb41bd6bn,
  0x5be0cd19137e2179n,
];
const SIGMA = [
  [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
  [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
  [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
  [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
  [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
  [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
  [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
  [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
  [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
  [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
];
const MASK64 = (1n << 64n) - 1n;

/** BLAKE2b with a selectable digest length (Nano checksums use 5 bytes). */
function blake2b(data: Uint8Array, outLen: number): Uint8Array {
  const h = IV.slice();
  h[0] = (h[0] as bigint) ^ 0x01010000n ^ BigInt(outLen);
  const rotr = (x: bigint, n: bigint): bigint => ((x >> n) | (x << (64n - n))) & MASK64;
  const word = (b: Uint8Array, off: number): bigint => {
    let w = 0n;
    for (let i = 7; i >= 0; i--) w = (w << 8n) | BigInt(b[off + i] as number);
    return w;
  };
  const blocks = Math.max(1, Math.ceil(data.length / 128));
  for (let bi = 0; bi < blocks; bi++) {
    const block = new Uint8Array(128);
    block.set(data.subarray(bi * 128, Math.min(data.length, (bi + 1) * 128)));
    const m: bigint[] = [];
    for (let i = 0; i < 16; i++) m.push(word(block, i * 8));
    const v = [...h, ...IV];
    v[12] = (v[12] as bigint) ^ BigInt(Math.min((bi + 1) * 128, data.length));
    if (bi === blocks - 1) v[14] = (v[14] as bigint) ^ MASK64;
    const G = (a: number, b: number, c: number, d: number, x: bigint, y: bigint): void => {
      v[a] = ((v[a] as bigint) + (v[b] as bigint) + x) & MASK64;
      v[d] = rotr((v[d] as bigint) ^ (v[a] as bigint), 32n);
      v[c] = ((v[c] as bigint) + (v[d] as bigint)) & MASK64;
      v[b] = rotr((v[b] as bigint) ^ (v[c] as bigint), 24n);
      v[a] = ((v[a] as bigint) + (v[b] as bigint) + y) & MASK64;
      v[d] = rotr((v[d] as bigint) ^ (v[a] as bigint), 16n);
      v[c] = ((v[c] as bigint) + (v[d] as bigint)) & MASK64;
      v[b] = rotr((v[b] as bigint) ^ (v[c] as bigint), 63n);
    };
    for (let r = 0; r < 12; r++) {
      const s = SIGMA[r % 10] as number[];
      G(0, 4, 8, 12, m[s[0] as number] as bigint, m[s[1] as number] as bigint);
      G(1, 5, 9, 13, m[s[2] as number] as bigint, m[s[3] as number] as bigint);
      G(2, 6, 10, 14, m[s[4] as number] as bigint, m[s[5] as number] as bigint);
      G(3, 7, 11, 15, m[s[6] as number] as bigint, m[s[7] as number] as bigint);
      G(0, 5, 10, 15, m[s[8] as number] as bigint, m[s[9] as number] as bigint);
      G(1, 6, 11, 12, m[s[10] as number] as bigint, m[s[11] as number] as bigint);
      G(2, 7, 8, 13, m[s[12] as number] as bigint, m[s[13] as number] as bigint);
      G(3, 4, 9, 14, m[s[14] as number] as bigint, m[s[15] as number] as bigint);
    }
    for (let i = 0; i < 8; i++)
      h[i] = ((h[i] as bigint) ^ (v[i] as bigint) ^ (v[i + 8] as bigint)) & MASK64;
  }
  const out = new Uint8Array(outLen);
  for (let i = 0; i < outLen; i++) {
    out[i] = Number(((h[Math.floor(i / 8)] as bigint) >> BigInt(8 * (i % 8))) & 0xffn);
  }
  return out;
}

export interface NanoAddressInfo {
  prefix: 'nano' | 'xrb';
  publicKey: string;
}

/** Validates a Nano address including its BLAKE2b-40 checksum. */
export function parseNanoAddress(address: string): NanoAddressInfo | undefined {
  const m = /^(nano|xrb)_([13456789abcdefghijkmnopqrstuwxyz]{60})$/.exec(address);
  if (!m) return undefined;
  let bits = '';
  for (const c of m[2] as string) bits += ALPHABET.indexOf(c).toString(2).padStart(5, '0');
  if (bits.slice(0, 4) !== '0000') return undefined;
  const key = new Uint8Array(32);
  for (let i = 0; i < 32; i++) key[i] = parseInt(bits.slice(4 + i * 8, 12 + i * 8), 2);
  const hash = blake2b(key, 5);
  for (let i = 0; i < 5; i++) {
    if (parseInt(bits.slice(260 + i * 8, 268 + i * 8), 2) !== (hash[4 - i] as number)) {
      return undefined;
    }
  }
  return {
    prefix: m[1] as 'nano' | 'xrb',
    publicKey: [...key].map((b) => b.toString(16).padStart(2, '0')).join(''),
  };
}

/** Formats raw units as XNO with 30 decimals, keeping the sign. */
export function formatXno(raw: bigint): string {
  const sign = raw < 0n ? '-' : '';
  const abs = raw < 0n ? -raw : raw;
  return `${sign}${abs / RAW_PER_XNO}.${(abs % RAW_PER_XNO).toString().padStart(30, '0')}`;
}

function isNanoCurrency(entry: Record<string, unknown>): boolean {
  const anchored = String(entry.anchor_asset ?? '').toUpperCase();
  const code = String(entry.code ?? '').toUpperCase();
  return anchored === 'XNO' || anchored === 'NANO' || /^[A-Z]?(XNO|NANO)$/.test(code);
}

export type BalanceProvider = (address: string) => Promise<bigint>;
/** Total supply of `code:issuer` in stroops. */
export type SupplyProvider = (code: string, issuer: string) => Promise<bigint>;

export interface NanoReserveOptions {
  rules?: RuleOverrides;
  probe?: boolean;
  balanceProvider?: BalanceProvider;
  supplyProvider?: SupplyProvider;
  nodeUrl?: string;
  timeoutMs?: number;
}

export interface ReserveReport {
  code: string;
  issuer: string;
  confirmedRaw: bigint;
  supplyStroops?: bigint;
  /** Confirmed reserve minus required reserve, in raw (negative = deficit). */
  deltaRaw?: bigint;
}

export interface NanoReserveResult {
  diagnostics: Diagnostic[];
  reports: ReserveReport[];
}

export class NanoReserveBalanceAuditor {
  private horizon = 'https://horizon.stellar.org';

  constructor(
    private readonly fetchImpl: typeof fetch = fetch,
    private readonly options: NanoReserveOptions = {},
  ) {}

  async audit(doc: Record<string, unknown>): Promise<NanoReserveResult> {
    const diagnostics: Diagnostic[] = [];
    const reports: ReserveReport[] = [];
    const push = (
      rule: string,
      fallback: 'error' | 'warning' | 'info',
      message: string,
      path: string,
      suggestion: string,
    ): void => {
      const severity = severityFor(rule, fallback, this.options.rules);
      if (severity === undefined) return;
      diagnostics.push({
        rule,
        severity,
        category: 'currencies',
        message,
        path,
        helpUri: SPEC,
        suggestion,
      });
    };
    if (isHttpsUrl(doc.HORIZON_URL)) this.horizon = trimTrailingSlashes(String(doc.HORIZON_URL));
    const currencies = Array.isArray(doc.CURRENCIES) ? doc.CURRENCIES : [];

    for (const [i, entry] of currencies.entries()) {
      if (!isRecord(entry) || !isNanoCurrency(entry)) continue;
      const path = `CURRENCIES[${i}]`;
      const raw = entry.collateral_addresses;
      if (!Array.isArray(raw) || raw.length === 0) {
        push(
          NO_ADDRESSES_RULE,
          'warning',
          `${path} is an XNO-backed asset but declares no collateral_addresses`,
          `${path}.collateral_addresses`,
          'List every custody account so holders can verify the reserve.',
        );
        continue;
      }
      const addresses: string[] = [];
      for (const [j, address] of raw.entries()) {
        const info = isString(address) ? parseNanoAddress(address) : undefined;
        const at = `${path}.collateral_addresses[${j}]`;
        if (!info) {
          push(
            ADDRESS_RULE,
            'error',
            `${at} is not a valid Nano address`,
            at,
            'Use a nano_ (or legacy xrb_) address with a valid BLAKE2b checksum.',
          );
        } else addresses.push(address as string);
      }
      if (this.options.probe && addresses.length > 0) {
        reports.push(await this.reconcile(entry, path, addresses, push));
      }
    }
    return { diagnostics, reports };
  }

  private async reconcile(
    entry: Record<string, unknown>,
    path: string,
    addresses: string[],
    push: (
      rule: string,
      fallback: 'error' | 'warning' | 'info',
      message: string,
      path: string,
      suggestion: string,
    ) => void,
  ): Promise<ReserveReport> {
    const code = String(entry.code ?? '');
    const issuer = String(entry.issuer ?? '');
    const report: ReserveReport = { code, issuer, confirmedRaw: 0n };
    let lookupFailed = false;

    for (const address of addresses) {
      try {
        report.confirmedRaw += await (this.options.balanceProvider ?? this.nodeBalance.bind(this))(
          address,
        );
      } catch (error) {
        lookupFailed = true;
        push(
          LOOKUP_RULE,
          'warning',
          `Balance for ${address} could not be fetched (${errorMessage(error)})`,
          `${path}.collateral_addresses`,
          'Retry, or point --audit-xno-reserves at a reachable Nano node RPC.',
        );
      }
    }
    if (lookupFailed || !isAccountId(issuer)) return report;

    try {
      const supply = await (this.options.supplyProvider ?? this.horizonSupply.bind(this))(
        code,
        issuer,
      );
      report.supplyStroops = supply;
      report.deltaRaw = report.confirmedRaw - supply * RAW_PER_STROOP;
    } catch (error) {
      push(
        LOOKUP_RULE,
        'warning',
        `Supply of ${code} could not be fetched (${errorMessage(error)})`,
        path,
        'Make sure HORIZON_URL is reachable.',
      );
      return report;
    }
    if ((report.deltaRaw as bigint) < 0n) {
      const deficit = -(report.deltaRaw as bigint);
      push(
        DEFICIT_RULE,
        'error',
        `${code} is under-reserved by ${formatXno(deficit)} XNO (${deficit} raw): ${formatXno(report.confirmedRaw)} XNO confirmed for ${formatXno((report.supplyStroops as bigint) * RAW_PER_STROOP)} XNO issued`,
        path,
        'Top up the custody accounts or burn excess supply until confirmed reserves cover issuance.',
      );
    }
    return report;
  }

  private async nodeBalance(address: string): Promise<bigint> {
    const url = trimTrailingSlashes(this.options.nodeUrl ?? 'https://rpc.nano.to');
    const res = await fetchWithTimeout(
      this.fetchImpl,
      url,
      {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ action: 'account_balance', account: address }),
      },
      this.options.timeoutMs,
    );
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const body: unknown = await res.json();
    if (!isRecord(body) || !isString(body.balance) || !/^\d+$/.test(body.balance)) {
      throw new Error('malformed Nano RPC response');
    }
    return BigInt(body.balance);
  }

  private async horizonSupply(code: string, issuer: string): Promise<bigint> {
    const url = `${this.horizon}/assets?asset_code=${encodeURIComponent(code)}&asset_issuer=${issuer}`;
    const res = await fetchWithTimeout(this.fetchImpl, url, {}, this.options.timeoutMs);
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const body: unknown = await res.json();
    const records = isRecord(body) && isRecord(body._embedded) ? body._embedded.records : undefined;
    const asset = Array.isArray(records) ? records[0] : undefined;
    if (!isRecord(asset)) throw new Error('asset not found on Horizon');
    const balances = isRecord(asset.balances) ? asset.balances : {};
    let total = 0n;
    for (const value of [
      ...Object.values(balances),
      asset.claimable_balances_amount,
      asset.liquidity_pools_amount,
      asset.contracts_amount,
    ]) {
      if (isString(value)) total += toScaled(value) ?? 0n;
    }
    return total;
  }
}

export async function auditNanoReserves(
  doc: Record<string, unknown>,
  fetchImpl: typeof fetch = fetch,
  options: NanoReserveOptions = {},
): Promise<NanoReserveResult> {
  return new NanoReserveBalanceAuditor(fetchImpl, options).audit(doc);
}

const def = (id: string, severity: 'error' | 'warning' | 'info', description: string): Rule => ({
  id,
  category: 'currencies',
  severity,
  description,
  run() {},
});

export const nanoReserveRules: Rule[] = [
  def(ADDRESS_RULE, 'error', 'XNO collateral addresses must be valid Nano addresses'),
  def(NO_ADDRESSES_RULE, 'warning', 'XNO-backed assets should declare collateral_addresses'),
  def(DEFICIT_RULE, 'error', 'Confirmed XNO reserves must cover the wrapped supply'),
  def(LOOKUP_RULE, 'warning', 'Reserve and supply lookups should succeed'),
];

export const nanoReserveRuleIds: readonly string[] = nanoReserveRules.map((r) => r.id);

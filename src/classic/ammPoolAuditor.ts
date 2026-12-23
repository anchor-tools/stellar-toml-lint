import { Asset, LiquidityPoolAsset, StrKey, getLiquidityPoolId } from '@stellar/stellar-base';
import {
  STROOPS,
  assetKey,
  decimalToStroops,
  embeddedRecords,
  horizonGet,
  stroopsToDecimal,
  type HorizonOptions,
  type JsonRecord,
} from './horizonClient.js';

export const CANONICAL_FEE_BP = 30;
export const STANDARD_TRADE_SIZES_USD = [100n, 1_000n, 10_000n] as const;
const BPS = 10_000n;
const CONCURRENCY = 5;
const USD_CODES = new Set(['USD', 'USDC', 'USDT']);

export interface AmmPoolFinding {
  code:
    | 'POOL_NOT_FOUND'
    | 'NO_ACTIVE_POOLS'
    | 'POOL_QUERY_FAILED'
    | 'POOL_MISMATCH'
    | 'NON_CANONICAL_FEE'
    | 'EMPTY_POOL'
    | 'DEPLETED_RESERVES'
    | 'INVARIANT_VIOLATION'
    | 'SINGLE_LP'
    | 'CONCENTRATED_SHARES'
    | 'IMBALANCED_RESERVES'
    | 'HIGH_PRICE_IMPACT'
    | 'NO_USD_REFERENCE'
    | 'AUTH_REQUIRED_RESTRICTED'
    | 'CLAWBACK_ENABLED'
    | 'ISSUER_QUERY_FAILED'
    | 'PAIRS_TRUNCATED';
  severity: 'high' | 'medium' | 'low' | 'info';
  message: string;
  poolId?: string;
}

export interface PriceImpact {
  sizeUsd: string;
  sell: string;
  amountIn: string;
  amountOut: string;
  /** Movement caused by the trade size alone, excluding the pool fee. */
  priceImpactBps: number;
  /** Total shortfall against the spot price, including the fee. */
  slippageBps: number;
}

export interface AmmPoolReport {
  poolId: string;
  assets: [string, string];
  exists: boolean;
  reserves?: [string, string];
  totalShares?: string;
  totalTrustlines?: number;
  feeBp?: number;
  /** Product of the two reserves in stroops. */
  k?: string;
  topHolderBps?: number;
  priceImpacts: PriceImpact[];
  findings: AmmPoolFinding[];
}

export interface AmmAuditReport {
  pairsChecked: number;
  activePools: number;
  pools: AmmPoolReport[];
  findings: AmmPoolFinding[];
  ok: boolean;
}

export interface AmmAuditOptions extends HorizonOptions {
  /** Pair every declared asset with XLM too. Defaults to true. */
  includeNative?: boolean;
  /** USD prices keyed by `native` or `CODE:ISSUER`, as decimals with up to seven places. */
  usdPrices?: Record<string, string>;
  /** Reserve, in whole units, below which a side counts as depleted. Defaults to 100. */
  minReserve?: bigint;
  /** Share of the pool one holder may own before a warning. Defaults to 8000. */
  maxHolderBps?: number;
  /** Price impact that triggers a warning at any standard size. Defaults to 1000. */
  maxPriceImpactBps?: number;
  maxPairs?: number;
}

export function sortAssets(a: Asset, b: Asset): [Asset, Asset] {
  return Asset.compare(a, b) <= 0 ? [a, b] : [b, a];
}

/** SHA-256 of the canonical LiquidityPoolParameters XDR, as lowercase hex. */
export function computePoolId(a: Asset, b: Asset): string {
  const [assetA, assetB] = sortAssets(a, b);
  const pool = new LiquidityPoolAsset(assetA, assetB, CANONICAL_FEE_BP);
  return getLiquidityPoolId('constant_product', pool.getLiquidityPoolParameters()).toString('hex');
}

/** Strict-send output of a constant-product swap, rounded down as stellar-core does. */
export function swapOutput(
  amountIn: bigint,
  reserveIn: bigint,
  reserveOut: bigint,
  feeBp: bigint,
): bigint {
  const effective = amountIn * (BPS - feeBp);
  return (effective * reserveOut) / (reserveIn * BPS + effective);
}

function ceilDiv(a: bigint, b: bigint): bigint {
  return (a + b - 1n) / b;
}

/** Extracts the unique classic assets, and their USD prices where the peg is declared. */
export function declaredAssets(toml: Record<string, unknown>): {
  assets: Asset[];
  usdPrices: Map<string, bigint>;
} {
  const assets = new Map<string, Asset>();
  const usdPrices = new Map<string, bigint>();
  const currencies = Array.isArray(toml.CURRENCIES) ? (toml.CURRENCIES as JsonRecord[]) : [];
  for (const { code, issuer, anchor_asset: anchorAsset } of currencies) {
    if (typeof code !== 'string') continue;
    let asset: Asset;
    if (issuer === undefined && (code === 'XLM' || code === 'native')) {
      asset = Asset.native();
    } else if (
      typeof issuer === 'string' &&
      StrKey.isValidEd25519PublicKey(issuer) &&
      /^[a-zA-Z0-9]{1,12}$/.test(code)
    ) {
      asset = new Asset(code, issuer);
    } else {
      continue;
    }
    assets.set(assetKey(asset), asset);
    if (anchorAsset === 'USD' || (anchorAsset === undefined && USD_CODES.has(code))) {
      usdPrices.set(assetKey(asset), STROOPS);
    }
  }
  return { assets: [...assets.values()], usdPrices };
}

interface IssuerFlags {
  authRequired: boolean;
  clawback: boolean;
}

export class AmmLiquidityPoolAuditor {
  constructor(private readonly options: AmmAuditOptions = {}) {}

  async audit(toml: Record<string, unknown>): Promise<AmmAuditReport> {
    const { assets, usdPrices } = declaredAssets(toml);
    for (const [key, price] of Object.entries(this.options.usdPrices ?? {})) {
      const parsed = decimalToStroops(price);
      if (parsed === 0n) throw new Error(`USD price for ${key} must be positive`);
      usdPrices.set(key, parsed);
    }
    const native = Asset.native();
    if (this.options.includeNative !== false && !assets.some((asset) => asset.isNative())) {
      assets.push(native);
    }

    const allPairs = assets.flatMap((a, i) => assets.slice(i + 1).map((b) => sortAssets(a, b)));
    const pairs = allPairs.slice(0, this.options.maxPairs ?? 300);
    const findings: AmmPoolFinding[] = [];
    if (pairs.length < allPairs.length) {
      findings.push({
        code: 'PAIRS_TRUNCATED',
        severity: 'low',
        message: `Checked ${pairs.length} of ${allPairs.length} asset pairs`,
      });
    }

    const issuers = new Map<string, Promise<IssuerFlags | undefined>>();
    const pools: AmmPoolReport[] = [];
    for (let i = 0; i < pairs.length; i += CONCURRENCY) {
      const batch = pairs.slice(i, i + CONCURRENCY);
      pools.push(
        ...(await Promise.all(batch.map((pair) => this.auditPair(pair, usdPrices, issuers)))),
      );
    }
    findings.push(...pools.flatMap((pool) => pool.findings));
    const activePools = pools.filter((pool) => pool.exists).length;
    if (activePools === 0 && !findings.some(({ code }) => code === 'POOL_QUERY_FAILED')) {
      findings.push({
        code: 'NO_ACTIVE_POOLS',
        severity: 'medium',
        message: 'None of the declared asset pairs has an active liquidity pool',
      });
    }
    return {
      pairsChecked: pairs.length,
      activePools,
      pools,
      findings,
      ok: findings.every(({ severity }) => severity !== 'high'),
    };
  }

  private async auditPair(
    pair: [Asset, Asset],
    usdPrices: Map<string, bigint>,
    issuers: Map<string, Promise<IssuerFlags | undefined>>,
  ): Promise<AmmPoolReport> {
    const poolId = computePoolId(...pair);
    const assets: [string, string] = [assetKey(pair[0]), assetKey(pair[1])];
    const label = assets.join(' / ');
    const report: AmmPoolReport = { poolId, assets, exists: false, priceImpacts: [], findings: [] };
    const add = (
      code: AmmPoolFinding['code'],
      severity: AmmPoolFinding['severity'],
      message: string,
    ): void => {
      report.findings.push({ code, severity, message: `${label}: ${message}`, poolId });
    };

    let reserves: [bigint, bigint];
    let shares: bigint;
    let feeBp: number;
    let trustlines: number;
    try {
      const record = await horizonGet(`/liquidity_pools/${poolId}`, this.options);
      if (!record) {
        add('POOL_NOT_FOUND', 'info', 'no liquidity pool exists for this pair');
        return report;
      }
      report.exists = true;
      const entries = record.reserves as JsonRecord[];
      if (record.id !== poolId || entries.map(({ asset }) => asset).join(' / ') !== label) {
        add('POOL_MISMATCH', 'high', 'Horizon returned a pool with a different ID or reserves');
        return report;
      }
      reserves = [decimalToStroops(entries[0]?.amount), decimalToStroops(entries[1]?.amount)];
      shares = decimalToStroops(record.total_shares);
      feeBp = Number(record.fee_bp);
      trustlines = Number(record.total_trustlines);
    } catch (error) {
      add('POOL_QUERY_FAILED', 'high', (error as Error).message);
      return report;
    }

    const k = reserves[0] * reserves[1];
    report.reserves = [stroopsToDecimal(reserves[0]), stroopsToDecimal(reserves[1])];
    report.totalShares = stroopsToDecimal(shares);
    report.totalTrustlines = trustlines;
    report.feeBp = feeBp;
    report.k = k.toString();

    if (feeBp !== CANONICAL_FEE_BP) {
      add('NON_CANONICAL_FEE', 'high', `fee is ${feeBp} bps instead of ${CANONICAL_FEE_BP}`);
    }
    // Shares start at sqrt(k), and fees and rounding only ever grow k, so shares^2 <= k holds.
    if (shares * shares > k) {
      add('INVARIANT_VIOLATION', 'high', 'reserves product is below the square of issued shares');
    }
    await this.checkIssuers(pair, issuers, add);
    if (k === 0n || shares === 0n) {
      add('EMPTY_POOL', 'high', 'pool has no usable reserves');
      return report;
    }
    const minReserve = (this.options.minReserve ?? 100n) * STROOPS;
    if (reserves.some((reserve) => reserve < minReserve)) {
      add('DEPLETED_RESERVES', 'medium', `a reserve is below ${stroopsToDecimal(minReserve)}`);
    }
    await this.checkConcentration(report, shares, trustlines, add);
    this.checkPrices(report, reserves, BigInt(feeBp), usdPrices, add);
    return report;
  }

  private async checkConcentration(
    report: AmmPoolReport,
    shares: bigint,
    trustlines: number,
    add: (
      code: AmmPoolFinding['code'],
      severity: AmmPoolFinding['severity'],
      message: string,
    ) => void,
  ): Promise<void> {
    if (trustlines <= 1) {
      report.topHolderBps = 10_000;
      add('SINGLE_LP', 'medium', 'a single provider can withdraw all liquidity');
      return;
    }
    let top = 0n;
    try {
      const page = await horizonGet(
        `/accounts?liquidity_pool=${report.poolId}&limit=200`,
        this.options,
      );
      for (const account of embeddedRecords(page)) {
        for (const balance of account.balances as JsonRecord[]) {
          if (balance.liquidity_pool_id !== report.poolId) continue;
          const held = decimalToStroops(balance.balance);
          if (held > top) top = held;
        }
      }
    } catch (error) {
      add('POOL_QUERY_FAILED', 'low', `could not list share holders: ${(error as Error).message}`);
      return;
    }
    // Only the first 200 holders are read, so for larger pools this is a lower bound.
    report.topHolderBps = Number((top * BPS) / shares);
    if (report.topHolderBps >= (this.options.maxHolderBps ?? 8_000)) {
      add(
        'CONCENTRATED_SHARES',
        'medium',
        `one provider holds ${report.topHolderBps} bps of shares`,
      );
    }
  }

  private checkPrices(
    report: AmmPoolReport,
    reserves: [bigint, bigint],
    feeBp: bigint,
    usdPrices: Map<string, bigint>,
    add: (
      code: AmmPoolFinding['code'],
      severity: AmmPoolFinding['severity'],
      message: string,
    ) => void,
  ): void {
    const prices = report.assets.map((asset) => usdPrices.get(asset));
    const [priceA, priceB] = prices;
    if (priceA === undefined && priceB === undefined) {
      add('NO_USD_REFERENCE', 'info', 'no USD price is known, so price impact was not computed');
      return;
    }
    if (priceA !== undefined && priceB !== undefined) {
      const valueA = reserves[0] * priceA;
      const valueB = reserves[1] * priceB;
      const [low, high] = valueA < valueB ? [valueA, valueB] : [valueB, valueA];
      const deviation = ((high - low) * BPS) / high;
      if (deviation > 500n) {
        add('IMBALANCED_RESERVES', 'medium', `pool is ${deviation} bps away from reference prices`);
      }
    }
    let worst = 0;
    for (const side of [0, 1] as const) {
      const price = prices[side];
      if (price === undefined) continue;
      const reserveIn = reserves[side];
      const reserveOut = reserves[side === 0 ? 1 : 0];
      for (const size of STANDARD_TRADE_SIZES_USD) {
        const amountIn = ceilDiv(size * STROOPS * STROOPS, price);
        const amountOut = swapOutput(amountIn, reserveIn, reserveOut, feeBp);
        const effective = amountIn * (BPS - feeBp);
        const priceImpactBps = Number(ceilDiv(effective * BPS, reserveIn * BPS + effective));
        const ideal = amountIn * reserveOut;
        worst = Math.max(worst, priceImpactBps);
        report.priceImpacts.push({
          sizeUsd: size.toString(),
          sell: report.assets[side],
          amountIn: stroopsToDecimal(amountIn),
          amountOut: stroopsToDecimal(amountOut),
          priceImpactBps,
          slippageBps: Number(ceilDiv((ideal - amountOut * reserveIn) * BPS, ideal)),
        });
      }
    }
    if (worst > (this.options.maxPriceImpactBps ?? 1_000)) {
      add('HIGH_PRICE_IMPACT', 'medium', `standard trades move the price by up to ${worst} bps`);
    }
  }

  private async checkIssuers(
    pair: [Asset, Asset],
    cache: Map<string, Promise<IssuerFlags | undefined>>,
    add: (
      code: AmmPoolFinding['code'],
      severity: AmmPoolFinding['severity'],
      message: string,
    ) => void,
  ): Promise<void> {
    const required: string[] = [];
    for (const asset of pair) {
      if (asset.isNative()) continue;
      const issuer = asset.getIssuer();
      let pending = cache.get(issuer);
      if (!pending) {
        pending = this.fetchFlags(issuer);
        cache.set(issuer, pending);
      }
      const flags = await pending;
      if (!flags) {
        add('ISSUER_QUERY_FAILED', 'low', `could not read the flags of issuer ${issuer}`);
        continue;
      }
      if (flags.authRequired) required.push(asset.getCode());
      if (flags.clawback) {
        add(
          'CLAWBACK_ENABLED',
          'medium',
          `${asset.getCode()} is AUTH_CLAWBACK_ENABLED, so pool reserves can be redeemed and clawed back`,
        );
      }
    }
    if (required.length > 0) {
      const scope = required.length === 1 ? 'only one side is' : 'both sides are';
      add(
        'AUTH_REQUIRED_RESTRICTED',
        'medium',
        `${scope} AUTH_REQUIRED (${required.join(', ')}), so only authorized accounts can join`,
      );
    }
  }

  private async fetchFlags(issuer: string): Promise<IssuerFlags | undefined> {
    try {
      const account = await horizonGet(`/accounts/${issuer}`, this.options);
      const flags = account?.flags as JsonRecord | undefined;
      return (
        flags && {
          authRequired: flags.auth_required === true,
          clawback: flags.auth_clawback_enabled === true,
        }
      );
    } catch {
      return undefined;
    }
  }
}

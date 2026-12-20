/**
 * Horizon SDEX orderbook depth, mid-price and liquidity health analyzer.
 *
 * All price, depth and VWAP arithmetic uses fixed-point BigInt values so wide
 * or tiny orderbooks never lose precision or produce NaN/Infinity.
 */
import { Networks } from '@stellar/stellar-base';

function stripTrailingSlashes(value: string): string {
  let end = value.length;
  while (end > 0 && value[end - 1] === '/') end--;
  return value.slice(0, end);
}

const SCALE_DECIMALS = 14;
const SCALE = 10n ** 14n;
const BPS_SCALE = 10000n;

export type LiquidityHealth = 'Healthy' | 'Thin' | 'One-Sided' | 'Empty';

export interface OrderbookLevel {
  price?: string | number;
  price_r?: { n: string | number; d: string | number };
  amount: string | number;
}

export interface OrderbookSnapshot {
  bids?: OrderbookLevel[];
  asks?: OrderbookLevel[];
}

export interface OrderbookAsset {
  code: string;
  issuer?: string;
}

export interface OrderbookQuoteAsset extends OrderbookAsset {
  native?: boolean;
}

export interface DepthBand {
  bidQuote: number;
  askQuote: number;
}

export interface VwapSlippageEntry {
  orderSize: number;
  side: 'buy' | 'sell';
  fillable: boolean;
  vwap: number | null;
  slippageBps: number | null;
}

export interface AssetLiquidityReport {
  asset: string;
  quote: string;
  health: LiquidityHealth;
  advertisedStatus?: string;
  bestBid: number | null;
  bestAsk: number | null;
  midPrice: number | null;
  spreadBps: number | null;
  depth: {
    within1Pct: DepthBand;
    within2Pct: DepthBand;
    within5Pct: DepthBand;
  };
  vwapSlippage: VwapSlippageEntry[];
  reasons: string[];
}

export interface OrderbookFinding {
  code: string;
  severity: 'error' | 'warning';
  asset: string;
  message: string;
  suggestion: string;
}

export interface OrderbookAuditReport {
  ok: boolean;
  horizonUrl?: string;
  assets: AssetLiquidityReport[];
  findings: OrderbookFinding[];
}

export interface OrderbookAnalyzerOptions {
  quote?: string | OrderbookQuoteAsset;
  horizonUrl?: string;
  fetchImpl?: typeof fetch;
  /** Snapshots keyed by `CODE:ISSUER` or `CODE`; bypasses Horizon fetches. */
  snapshots?: Record<string, OrderbookSnapshot>;
  standardOrderSizes?: (string | number)[];
  minDepthQuote?: string | number;
  maxSpreadBps?: number;
}

interface ParsedLevel {
  price: bigint;
  amount: bigint;
}

function parseScaled(value: string | number | undefined, label: string): bigint {
  if (value === undefined) throw new Error(`Missing ${label}.`);
  const text = typeof value === 'number' ? value.toString() : value.trim();
  if (!/^\d+(\.\d+)?$/.test(text) && !/^\.\d+$/.test(text)) {
    throw new Error(`Invalid ${label} "${text}".`);
  }
  const [whole = '0', fraction = ''] = text.split('.');
  if (fraction.length > SCALE_DECIMALS) {
    throw new Error(`${label} "${text}" has more than ${SCALE_DECIMALS} decimal places.`);
  }
  return BigInt(whole || '0') * SCALE + BigInt(fraction.padEnd(SCALE_DECIMALS, '0') || '0');
}

function ratioScaled(numerator: string | number, denominator: string | number): bigint {
  const n = parseScaled(numerator, 'price numerator');
  const d = parseScaled(denominator, 'price denominator');
  if (d === 0n) throw new Error('Orderbook price denominator must not be zero.');
  return (n * SCALE) / d;
}

function toNumber(value: bigint): number {
  return Number(value) / Number(SCALE);
}

function round(value: number, digits = 6): number {
  if (!Number.isFinite(value)) return 0;
  const factor = 10 ** digits;
  return Math.round(value * factor) / factor;
}

function parseLevel(level: OrderbookLevel): ParsedLevel | undefined {
  let price: bigint;
  try {
    if (level.price_r !== undefined) {
      price = ratioScaled(level.price_r.n, level.price_r.d);
    } else if (level.price !== undefined) {
      price = parseScaled(level.price, 'price');
    } else {
      return undefined;
    }
  } catch {
    return undefined;
  }
  let amount: bigint;
  try {
    amount = parseScaled(level.amount, 'amount');
  } catch {
    return undefined;
  }
  if (price <= 0n || amount <= 0n) return undefined;
  return { price, amount };
}

function parseSide(levels: OrderbookLevel[] | undefined): ParsedLevel[] {
  if (!Array.isArray(levels)) return [];
  return levels.map(parseLevel).filter((level): level is ParsedLevel => level !== undefined);
}

function notional(level: ParsedLevel): bigint {
  return (level.price * level.amount) / SCALE;
}

function depthWithinBand(levels: ParsedLevel[], mid: bigint, percent: number): bigint {
  return levels.reduce((total, level) => {
    const lower = (mid * BigInt(100 - percent)) / 100n;
    const upper = (mid * BigInt(100 + percent)) / 100n;
    if (level.price < lower || level.price > upper) return total;
    return total + notional(level);
  }, 0n);
}

function walkVwap(
  levels: ParsedLevel[],
  orderSize: bigint,
): { fillable: boolean; vwap: bigint | null } {
  let remaining = orderSize;
  let spent = 0n;
  let filled = 0n;
  for (const level of levels) {
    if (remaining <= 0n) break;
    const take = level.amount < remaining ? level.amount : remaining;
    spent += (level.price * take) / SCALE;
    filled += take;
    remaining -= take;
  }
  if (remaining > 0n || filled === 0n) return { fillable: false, vwap: null };
  return { fillable: true, vwap: (spent * SCALE) / filled };
}

function formatAsset(asset: OrderbookAsset): string {
  return asset.issuer ? `${asset.code}:${asset.issuer}` : asset.code;
}

function currenciesOf(doc: Record<string, unknown>): Record<string, unknown>[] {
  return Array.isArray(doc.CURRENCIES)
    ? doc.CURRENCIES.filter(
        (entry): entry is Record<string, unknown> =>
          typeof entry === 'object' && entry !== null && !Array.isArray(entry),
      )
    : [];
}

function defaultHorizonUrl(doc: Record<string, unknown>): string {
  if (typeof doc.HORIZON_URL === 'string' && doc.HORIZON_URL.trim() !== '') {
    return stripTrailingSlashes(doc.HORIZON_URL);
  }
  return doc.NETWORK_PASSPHRASE === Networks.TESTNET
    ? 'https://horizon-testnet.stellar.org'
    : 'https://horizon.stellar.org';
}

function resolveQuote(
  quoteOption: string | OrderbookQuoteAsset | undefined,
  doc: Record<string, unknown>,
): OrderbookQuoteAsset {
  const inspect = (code: string): OrderbookQuoteAsset => {
    if (code.toUpperCase() === 'XLM' || code.toUpperCase() === 'NATIVE') {
      return { code: 'XLM', native: true };
    }
    const [assetCode = '', explicitIssuer] = code.split(':');
    if (explicitIssuer) return { code: assetCode, issuer: explicitIssuer };
    const match = currenciesOf(doc).find((entry) => entry.code === assetCode);
    if (match && typeof match.code === 'string' && typeof match.issuer === 'string') {
      return { code: match.code, issuer: match.issuer };
    }
    throw new Error(
      `Quote asset "${code}" is not declared in stellar.toml. Use XLM or CODE:ISSUER.`,
    );
  };

  if (typeof quoteOption === 'object') {
    if (quoteOption.native || quoteOption.code.toUpperCase() === 'XLM') {
      return { code: 'XLM', native: true };
    }
    return quoteOption;
  }
  if (typeof quoteOption === 'string' && quoteOption.trim() !== '') {
    return inspect(quoteOption.trim());
  }
  return { code: 'XLM', native: true };
}

/**
 * Pure orderbook metric and health calculator. Useful for offline snapshots
 * and deterministic unit tests without any HTTP calls.
 */
export function analyzeOrderbookSnapshot(
  snapshot: OrderbookSnapshot,
  options: {
    asset?: OrderbookAsset;
    quote?: OrderbookQuoteAsset;
    advertisedStatus?: string;
    standardOrderSizes?: (string | number)[];
    minDepthQuote?: string | number;
    maxSpreadBps?: number;
  } = {},
): AssetLiquidityReport {
  const asset = options.asset ?? { code: 'ASSET' };
  const quote = options.quote ?? { code: 'XLM', native: true };
  const bids = parseSide(snapshot.bids).sort((a, b) =>
    a.price === b.price ? 0 : a.price > b.price ? -1 : 1,
  );
  const asks = parseSide(snapshot.asks).sort((a, b) =>
    a.price === b.price ? 0 : a.price < b.price ? -1 : 1,
  );

  const orderSizes = (options.standardOrderSizes ?? ['10', '100']).map((size) =>
    parseScaled(size, 'standard order size'),
  );
  const minDepth = parseScaled(options.minDepthQuote ?? '100', 'minDepthQuote');
  const maxSpreadBps = options.maxSpreadBps ?? 200;

  const emptyDepth = { bidQuote: 0, askQuote: 0 };
  const zeroVwap = orderSizes.flatMap((size): VwapSlippageEntry[] => [
    { orderSize: toNumber(size), side: 'buy', fillable: false, vwap: null, slippageBps: null },
    { orderSize: toNumber(size), side: 'sell', fillable: false, vwap: null, slippageBps: null },
  ]);

  if (bids.length === 0 && asks.length === 0) {
    return {
      asset: formatAsset(asset),
      quote: formatAsset(quote),
      health: 'Empty',
      ...(options.advertisedStatus !== undefined
        ? { advertisedStatus: options.advertisedStatus }
        : {}),
      bestBid: null,
      bestAsk: null,
      midPrice: null,
      spreadBps: null,
      depth: {
        within1Pct: emptyDepth,
        within2Pct: emptyDepth,
        within5Pct: emptyDepth,
      },
      vwapSlippage: zeroVwap,
      reasons: ['Orderbook has no bids or asks'],
    };
  }

  const bestBid = bids[0]?.price ?? null;
  const bestAsk = asks[0]?.price ?? null;
  if (bestBid === null || bestAsk === null) {
    const missingSide = bestBid === null ? 'bids' : 'asks';
    return {
      asset: formatAsset(asset),
      quote: formatAsset(quote),
      health: 'One-Sided',
      ...(options.advertisedStatus !== undefined
        ? { advertisedStatus: options.advertisedStatus }
        : {}),
      bestBid: bestBid === null ? null : toNumber(bestBid),
      bestAsk: bestAsk === null ? null : toNumber(bestAsk),
      midPrice: null,
      spreadBps: null,
      depth: {
        within1Pct: emptyDepth,
        within2Pct: emptyDepth,
        within5Pct: emptyDepth,
      },
      vwapSlippage: zeroVwap,
      reasons: [`Orderbook has no ${missingSide}`],
    };
  }

  const mid = (bestBid + bestAsk) / 2n;
  const depth1 = {
    bidQuote: toNumber(depthWithinBand(bids, mid, 1)),
    askQuote: toNumber(depthWithinBand(asks, mid, 1)),
  };
  const depth2 = {
    bidQuote: toNumber(depthWithinBand(bids, mid, 2)),
    askQuote: toNumber(depthWithinBand(asks, mid, 2)),
  };
  const depth5 = {
    bidQuote: toNumber(depthWithinBand(bids, mid, 5)),
    askQuote: toNumber(depthWithinBand(asks, mid, 5)),
  };
  const spreadBps = mid === 0n ? 0 : Number(((bestAsk - bestBid) * BPS_SCALE) / mid);

  const vwapSlippage: VwapSlippageEntry[] = [];
  let unfillable = false;
  for (const size of orderSizes) {
    for (const side of ['buy', 'sell'] as const) {
      const levels = side === 'buy' ? asks : bids;
      const walk = walkVwap(levels, size);
      if (!walk.fillable || walk.vwap === null) {
        unfillable = true;
        vwapSlippage.push({
          orderSize: toNumber(size),
          side,
          fillable: false,
          vwap: null,
          slippageBps: null,
        });
        continue;
      }
      const diff = side === 'buy' ? walk.vwap - mid : mid - walk.vwap;
      const slippageBps = mid === 0n ? 0 : Number((diff * BPS_SCALE) / mid);
      vwapSlippage.push({
        orderSize: toNumber(size),
        side,
        fillable: true,
        vwap: round(toNumber(walk.vwap)),
        slippageBps: round(slippageBps, 4),
      });
    }
  }

  const reasons: string[] = [];
  let health: LiquidityHealth = 'Healthy';

  const bidDepth2 = depthWithinBand(bids, mid, 2);
  const askDepth2 = depthWithinBand(asks, mid, 2);
  const totalBidDepth = bids.reduce((total, level) => total + notional(level), 0n);
  const totalAskDepth = asks.reduce((total, level) => total + notional(level), 0n);
  if (totalBidDepth * 10n < totalAskDepth || totalAskDepth * 10n < totalBidDepth) {
    health = 'One-Sided';
    if (totalBidDepth * 10n < totalAskDepth) reasons.push('Ask-side sell wall dominates bid depth');
    else reasons.push('Bid-side depth dominates ask depth');
  }

  if (health !== 'One-Sided') {
    if (spreadBps > maxSpreadBps) {
      health = 'Thin';
      reasons.push(`Bid-ask spread ${round(spreadBps, 2)} bps exceeds ${maxSpreadBps} bps`);
    }
    if (bidDepth2 < minDepth || askDepth2 < minDepth) {
      health = 'Thin';
      reasons.push(`Top-of-book depth within 2% is below ${toNumber(minDepth)} quote units`);
    }
    if (unfillable) {
      health = 'Thin';
      reasons.push('Standard order size cannot be fully filled');
    }
  }

  return {
    asset: formatAsset(asset),
    quote: formatAsset(quote),
    health,
    ...(options.advertisedStatus !== undefined
      ? { advertisedStatus: options.advertisedStatus }
      : {}),
    bestBid: round(toNumber(bestBid)),
    bestAsk: round(toNumber(bestAsk)),
    midPrice: round(toNumber(mid)),
    spreadBps: round(spreadBps, 4),
    depth: {
      within1Pct: { bidQuote: round(depth1.bidQuote), askQuote: round(depth1.askQuote) },
      within2Pct: { bidQuote: round(depth2.bidQuote), askQuote: round(depth2.askQuote) },
      within5Pct: { bidQuote: round(depth5.bidQuote), askQuote: round(depth5.askQuote) },
    },
    vwapSlippage,
    reasons,
  };
}

export class OrderbookLiquidityAnalyzer {
  private readonly defaults: OrderbookAnalyzerOptions;

  constructor(options: OrderbookAnalyzerOptions = {}) {
    this.defaults = options;
  }

  setFetchImpl(fetchImpl: typeof fetch): void {
    this.defaults.fetchImpl = fetchImpl;
  }

  /** Fetches (or loads from snapshots) orderbooks for every declared asset. */
  async analyze(
    doc: Record<string, unknown>,
    options: OrderbookAnalyzerOptions = {},
  ): Promise<OrderbookAuditReport> {
    const opts = { ...this.defaults, ...options };
    const quote = resolveQuote(opts.quote, doc);
    const horizonUrl =
      opts.horizonUrl === undefined
        ? defaultHorizonUrl(doc)
        : stripTrailingSlashes(opts.horizonUrl);
    const fetchImpl = opts.fetchImpl ?? fetch;
    const assets: AssetLiquidityReport[] = [];
    const findings: OrderbookFinding[] = [];

    for (const entry of currenciesOf(doc)) {
      if (typeof entry.code !== 'string' || typeof entry.issuer !== 'string') continue;
      const asset: OrderbookAsset = { code: entry.code, issuer: entry.issuer };
      const key = formatAsset(asset);
      let snapshot = opts.snapshots?.[key] ?? opts.snapshots?.[asset.code];
      if (!snapshot) {
        snapshot = await this.fetchOrderbook(horizonUrl, asset, quote, fetchImpl);
      }
      const report = analyzeOrderbookSnapshot(snapshot, {
        asset,
        quote,
        ...(typeof entry.status === 'string' ? { advertisedStatus: entry.status } : {}),
        ...(opts.standardOrderSizes ? { standardOrderSizes: opts.standardOrderSizes } : {}),
        ...(opts.minDepthQuote !== undefined ? { minDepthQuote: opts.minDepthQuote } : {}),
        ...(opts.maxSpreadBps !== undefined ? { maxSpreadBps: opts.maxSpreadBps } : {}),
      });
      assets.push(report);

      if (entry.status === 'live' && report.health !== 'Healthy') {
        findings.push({
          code: 'orderbook/illiquid-live-asset',
          severity: 'error',
          asset: key,
          message: `${key} is advertised with status="live" but its SDEX liquidity is ${report.health}${report.reasons.length > 0 ? ` (${report.reasons.join('; ')})` : ''}.`,
          suggestion:
            'Provide two-sided liquidity within a 2% spread and sufficient depth, or change status from "live" until the book is healthy.',
        });
      }
    }

    return {
      ok: !findings.some((finding) => finding.severity === 'error'),
      horizonUrl,
      assets,
      findings,
    };
  }

  private async fetchOrderbook(
    horizonUrl: string,
    asset: OrderbookAsset,
    quote: OrderbookQuoteAsset,
    fetchImpl: typeof fetch,
  ): Promise<OrderbookSnapshot> {
    const params = new URLSearchParams();
    params.set(
      'selling_asset_type',
      asset.issuer ? (asset.code.length > 4 ? 'credit_alphanum12' : 'credit_alphanum4') : 'native',
    );
    if (asset.issuer) {
      params.set('selling_asset_code', asset.code);
      params.set('selling_asset_issuer', asset.issuer);
    }
    params.set(
      'buying_asset_type',
      quote.native ? 'native' : quote.code.length > 4 ? 'credit_alphanum12' : 'credit_alphanum4',
    );
    if (!quote.native) {
      params.set('buying_asset_code', quote.code);
      if (quote.issuer) params.set('buying_asset_issuer', quote.issuer);
    }

    const response = await fetchImpl(`${horizonUrl}/order_book?${params.toString()}`);
    if (!response.ok) {
      throw new Error(
        `Horizon order_book request for ${formatAsset(asset)} returned HTTP ${response.status}.`,
      );
    }
    const body = (await response.json()) as OrderbookSnapshot;
    return { bids: body.bids ?? [], asks: body.asks ?? [] };
  }
}

export async function auditOrderbook(
  doc: Record<string, unknown>,
  options: OrderbookAnalyzerOptions = {},
): Promise<OrderbookAuditReport> {
  return new OrderbookLiquidityAnalyzer().analyze(doc, options);
}

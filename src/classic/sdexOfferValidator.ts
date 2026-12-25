import { Asset, StrKey, xdr } from '@stellar/stellar-base';
import {
  assetKey,
  decimalToStroops,
  horizonCollect,
  stroopsToDecimal,
  type HorizonOptions,
  type JsonRecord,
} from './horizonClient.js';

export const INT32_MAX = 2147483647n;
/** Each open offer locks one 0.5 XLM base reserve. */
export const OFFER_RESERVE_STROOPS = 5_000_000n;
const BPS = 10_000n;

export interface RationalPrice {
  n: bigint;
  d: bigint;
}

export type OfferKind = 'manageSell' | 'manageBuy' | 'createPassiveSell' | 'horizon';

export interface SdexOffer {
  kind: OfferKind;
  /** "0" for offers an envelope is about to create. */
  offerId: string;
  seller: string;
  selling: Asset;
  buying: Asset;
  /** As submitted: units of `buying` for manageBuy, of `selling` otherwise. */
  amount: bigint;
  /** As submitted: selling per buying for manageBuy, buying per selling otherwise. */
  price: RationalPrice;
  /** Horizon's rounded decimal rendering of the price. */
  decimalPrice?: string;
  lastModified?: string;
}

export interface SdexFinding {
  code:
    | 'INVALID_PRICE'
    | 'UNREDUCED_PRICE'
    | 'PRICE_PRECISION_LOSS'
    | 'INVALID_AMOUNT'
    | 'SAME_ASSET'
    | 'DUST_OFFER'
    | 'STALE_OFFER'
    | 'SELF_CROSSING'
    | 'CROSSED_BOOK'
    | 'SPREAD_EXCEEDED'
    | 'ONE_SIDED_BOOK'
    | 'RESULTS_TRUNCATED';
  severity: 'high' | 'medium' | 'low' | 'info';
  message: string;
  offer?: string;
}

export interface SdexBookReport {
  base: string;
  quote: string;
  /** Prices are quote per base, as exact fractions. */
  bestBid?: string;
  bestAsk?: string;
  /** Spread over the midpoint, rounded up; negative when the book is crossed. */
  spreadBps?: number;
}

export interface SdexReport {
  offersChecked: number;
  cancellations: number;
  books: SdexBookReport[];
  findings: SdexFinding[];
  ok: boolean;
}

export interface SdexValidationOptions {
  maxSpreadBps?: number;
  /** Minimum offer size in stroops of the selling asset, for assets with no XLM side. */
  minAmount?: bigint;
  maxAgeSeconds?: number;
  now?: Date;
}

export function gcd(a: bigint, b: bigint): bigint {
  while (b !== 0n) [a, b] = [b, a % b];
  return a;
}

/** Negative, zero or positive as a is below, equal to or above b, without any division. */
export function comparePrices(a: RationalPrice, b: RationalPrice): bigint {
  return a.n * b.d - b.n * a.d;
}

function invert(price: RationalPrice): RationalPrice {
  return { n: price.d, d: price.n };
}

export function isValidPrice({ n, d }: RationalPrice): boolean {
  return n > 0n && d > 0n && n <= INT32_MAX && d <= INT32_MAX;
}

export function parseDecimal(value: string): RationalPrice {
  const match = /^(\d+)(?:\.(\d+))?$/.exec(value);
  if (!match) throw new Error(`Invalid decimal price "${value}"`);
  const fraction = match[2] ?? '';
  const d = 10n ** BigInt(fraction.length);
  const n = BigInt(`${match[1]}${fraction}`);
  const divisor = gcd(n, d);
  return { n: n / divisor, d: d / divisor };
}

/** Last continued-fraction convergent of a decimal that fits Stellar's int32 price. */
export function approximatePrice(value: string): {
  price: RationalPrice;
  exact: boolean;
  /** Relative error in parts per billion, rounded up. */
  errorPpb: bigint;
} {
  const target = parseDecimal(value);
  let { n: a, d: b } = target;
  let previous: RationalPrice = { n: 0n, d: 1n };
  let current: RationalPrice = { n: 1n, d: 0n };
  while (b !== 0n) {
    const term = a / b;
    const next = { n: term * current.n + previous.n, d: term * current.d + previous.d };
    if (next.n > INT32_MAX || next.d > INT32_MAX) break;
    [previous, current] = [current, next];
    [a, b] = [b, a % b];
  }
  if (!isValidPrice(current)) {
    throw new RangeError(`Price ${value} cannot be represented as an int32 fraction`);
  }
  const difference = comparePrices(current, target);
  const error = (difference < 0n ? -difference : difference) * 1_000_000_000n;
  const scale = target.n * current.d;
  return { price: current, exact: difference === 0n, errorPpb: (error + scale - 1n) / scale };
}

/** Exact midpoint spread as a fraction of basis points. */
export function spreadBps(bid: RationalPrice, ask: RationalPrice): RationalPrice {
  const askCross = ask.n * bid.d;
  const bidCross = bid.n * ask.d;
  return { n: (askCross - bidCross) * 2n * BPS, d: askCross + bidCross };
}

/** Muxed IDs share one ledger account, so self-crossing has to compare the base key. */
function address(account: xdr.MuxedAccount): string {
  return StrKey.encodeEd25519PublicKey(
    account.switch().name === 'keyTypeMuxedEd25519'
      ? account.med25519().ed25519()
      : account.ed25519(),
  );
}

function toOffer(
  kind: OfferKind,
  seller: string,
  op: { selling(): xdr.Asset; buying(): xdr.Asset; price(): xdr.Price },
  amount: xdr.Int64,
  offerId: string,
): SdexOffer {
  return {
    kind,
    offerId,
    seller,
    selling: Asset.fromOperation(op.selling()),
    buying: Asset.fromOperation(op.buying()),
    amount: BigInt(amount.toString()),
    price: { n: BigInt(op.price().n()), d: BigInt(op.price().d()) },
  };
}

/** Extracts the offer operations of a v0, v1 or fee-bump transaction envelope. */
export function parseEnvelopeOffers(base64: string): SdexOffer[] {
  let envelope: xdr.TransactionEnvelope;
  try {
    envelope = xdr.TransactionEnvelope.fromXDR(base64.trim(), 'base64');
  } catch (error) {
    throw new Error('Invalid transaction envelope XDR', { cause: error });
  }
  let source: string;
  let operations: xdr.Operation[];
  if (envelope.switch().name === 'envelopeTypeTxV0') {
    const tx = envelope.v0().tx();
    source = StrKey.encodeEd25519PublicKey(tx.sourceAccountEd25519());
    operations = tx.operations();
  } else {
    const inner =
      envelope.switch().name === 'envelopeTypeTxFeeBump'
        ? envelope.feeBump().tx().innerTx().v1()
        : envelope.v1();
    source = address(inner.tx().sourceAccount());
    operations = inner.tx().operations();
  }
  return operations.flatMap((operation) => {
    const opSource = operation.sourceAccount();
    const seller = opSource ? address(opSource) : source;
    const body = operation.body();
    switch (body.switch().name) {
      case 'manageSellOffer': {
        const op = body.manageSellOfferOp();
        return [toOffer('manageSell', seller, op, op.amount(), op.offerId().toString())];
      }
      case 'manageBuyOffer': {
        const op = body.manageBuyOfferOp();
        return [toOffer('manageBuy', seller, op, op.buyAmount(), op.offerId().toString())];
      }
      case 'createPassiveSellOffer': {
        const op = body.createPassiveSellOfferOp();
        return [toOffer('createPassiveSell', seller, op, op.amount(), '0')];
      }
      default:
        return [];
    }
  });
}

function horizonAsset(value: unknown): Asset {
  const asset = value as { asset_type: string; asset_code: string; asset_issuer: string };
  return asset.asset_type === 'native'
    ? Asset.native()
    : new Asset(asset.asset_code, asset.asset_issuer);
}

export function parseHorizonOffer(record: JsonRecord): SdexOffer {
  const price = record.price_r as { n: number | string; d: number | string };
  return {
    kind: 'horizon',
    offerId: String(record.id),
    seller: String(record.seller),
    selling: horizonAsset(record.selling),
    buying: horizonAsset(record.buying),
    amount: decimalToStroops(record.amount),
    price: { n: BigInt(price.n), d: BigInt(price.d) },
    ...(typeof record.price === 'string' ? { decimalPrice: record.price } : {}),
    ...(typeof record.last_modified_time === 'string'
      ? { lastModified: record.last_modified_time }
      : {}),
  };
}

interface RestingOffer {
  label: string;
  offerId: string;
  seller: string;
  passive: boolean;
  /** Quote per base. */
  price: RationalPrice;
}

interface Book {
  base: string;
  quote: string;
  bids: RestingOffer[];
  asks: RestingOffer[];
}

function best(offers: RestingOffer[], side: 'bids' | 'asks'): RestingOffer | undefined {
  return offers.reduce<RestingOffer | undefined>((top, offer) => {
    if (!top) return offer;
    const order = comparePrices(offer.price, top.price);
    return (side === 'bids' ? order > 0n : order < 0n) ? offer : top;
  }, undefined);
}

export class SdexOfferValidator {
  constructor(private readonly options: SdexValidationOptions = {}) {}

  /**
   * Applies offers in order, as the ledger would: resting offers first, then envelope operations.
   * Crossing is checked as each offer arrives, so a later cancellation does not hide it.
   */
  validate(offers: SdexOffer[]): SdexReport {
    const findings: SdexFinding[] = [];
    const books = new Map<string, Book>();
    let cancellations = 0;

    offers.forEach((offer, index) => {
      const label =
        offer.offerId === '0' ? `operation offer #${index + 1}` : `offer ${offer.offerId}`;
      const add = (
        code: SdexFinding['code'],
        severity: SdexFinding['severity'],
        message: string,
      ): void => {
        findings.push({ code, severity, message: `${label}: ${message}`, offer: label });
      };
      const wasPassive = this.remove(books, offer.offerId);
      if (offer.amount === 0n && offer.offerId !== '0') {
        cancellations++;
        return;
      }
      if (!this.checkOffer(offer, add)) return;

      const [first, second] =
        Asset.compare(offer.selling, offer.buying) < 0
          ? [offer.selling, offer.buying]
          : [offer.buying, offer.selling];
      const key = `${assetKey(first)}/${assetKey(second)}`;
      const book = books.get(key) ?? {
        base: assetKey(first),
        quote: assetKey(second),
        bids: [],
        asks: [],
      };
      books.set(key, book);
      const isAsk = offer.selling === first;
      const sellPrice = offer.kind === 'manageBuy' ? invert(offer.price) : offer.price;
      const resting: RestingOffer = {
        label,
        offerId: offer.offerId,
        seller: offer.seller,
        passive: wasPassive || offer.kind === 'createPassiveSell',
        price: isAsk ? sellPrice : invert(sellPrice),
      };
      this.checkCrossing(resting, isAsk ? book.bids : book.asks, isAsk, add);
      (isAsk ? book.asks : book.bids).push(resting);
    });

    const reports = [...books.values()]
      .filter((book) => book.bids.length + book.asks.length > 0)
      .map((book) => this.summarize(book, findings));
    return {
      offersChecked: offers.length,
      cancellations,
      books: reports,
      findings,
      ok: findings.every(({ severity }) => severity !== 'high'),
    };
  }

  /** Validates an account's live offers, optionally followed by a transaction it plans to send. */
  async auditAccount(
    account: string,
    options: HorizonOptions & { envelopeXdr?: string; maxPages?: number } = {},
  ): Promise<SdexReport> {
    if (!StrKey.isValidEd25519PublicKey(account)) throw new Error(`Invalid account "${account}"`);
    const { records, truncated } = await horizonCollect(
      `/accounts/${account}/offers`,
      options,
      options.maxPages ?? 10,
    );
    const planned = options.envelopeXdr ? parseEnvelopeOffers(options.envelopeXdr) : [];
    const report = this.validate([...records.map(parseHorizonOffer), ...planned]);
    if (truncated) {
      report.findings.push({
        code: 'RESULTS_TRUNCATED',
        severity: 'low',
        message: `Only the first ${records.length} offers were checked`,
      });
    }
    return report;
  }

  /** Drops a replaced or cancelled offer; reports whether it was passive, which updates keep. */
  private remove(books: Map<string, Book>, offerId: string): boolean {
    if (offerId === '0') return false;
    let passive = false;
    for (const book of books.values()) {
      for (const side of ['bids', 'asks'] as const) {
        passive ||= book[side].some((offer) => offer.offerId === offerId && offer.passive);
        book[side] = book[side].filter((offer) => offer.offerId !== offerId);
      }
    }
    return passive;
  }

  private checkOffer(
    offer: SdexOffer,
    add: (code: SdexFinding['code'], severity: SdexFinding['severity'], message: string) => void,
  ): boolean {
    const { n, d } = offer.price;
    let valid = true;
    if (!isValidPrice(offer.price)) {
      add('INVALID_PRICE', 'high', `price ${n}/${d} must use positive int32 terms`);
      valid = false;
    }
    if (offer.amount <= 0n) {
      add('INVALID_AMOUNT', 'high', 'a new offer needs a positive amount');
      valid = false;
    }
    if (offer.selling.equals(offer.buying)) {
      add('SAME_ASSET', 'high', 'selling and buying assets are identical');
      valid = false;
    }
    if (!valid) return false;

    const divisor = gcd(n, d);
    if (divisor > 1n) {
      add('UNREDUCED_PRICE', 'info', `price ${n}/${d} reduces to ${n / divisor}/${d / divisor}`);
    }
    if (offer.decimalPrice !== undefined) {
      const decimal = parseDecimal(offer.decimalPrice);
      const difference = comparePrices(offer.price, decimal);
      const magnitude = difference < 0n ? -difference : difference;
      // Horizon rounds to seven places, so anything beyond one unit there is a real mismatch.
      if (magnitude * 10_000_000n > d * decimal.d) {
        add('PRICE_PRECISION_LOSS', 'medium', `${n}/${d} does not match ${offer.decimalPrice}`);
      } else if (decimal.n === 0n || magnitude * BPS > decimal.n * d) {
        add('PRICE_PRECISION_LOSS', 'low', `${offer.decimalPrice} loses over 1 bps of ${n}/${d}`);
      }
    }
    this.checkSize(offer, add);
    const { maxAgeSeconds } = this.options;
    if (maxAgeSeconds !== undefined && offer.lastModified !== undefined) {
      const now = (this.options.now ?? new Date()).getTime();
      if (now - Date.parse(offer.lastModified) > maxAgeSeconds * 1000) {
        add('STALE_OFFER', 'medium', `not updated since ${offer.lastModified}`);
      }
    }
    return true;
  }

  private checkSize(
    offer: SdexOffer,
    add: (code: SdexFinding['code'], severity: SdexFinding['severity'], message: string) => void,
  ): void {
    const { n, d } = offer.price;
    const counter = (offer.amount * n) / d;
    const [sold, bought] =
      offer.kind === 'manageBuy' ? [counter, offer.amount] : [offer.amount, counter];
    const native = offer.selling.isNative() ? sold : offer.buying.isNative() ? bought : undefined;
    if (sold === 0n || bought === 0n) {
      add('DUST_OFFER', 'medium', 'one side of the trade rounds to zero stroops');
    } else if (native !== undefined && native < OFFER_RESERVE_STROOPS) {
      add(
        'DUST_OFFER',
        'medium',
        `worth ${stroopsToDecimal(native)} XLM, less than the 0.5 XLM reserve it locks`,
      );
    } else if (this.options.minAmount !== undefined && sold < this.options.minAmount) {
      add('DUST_OFFER', 'medium', `sells ${stroopsToDecimal(sold)}, below the minimum size`);
    }
  }

  private checkCrossing(
    offer: RestingOffer,
    opposite: RestingOffer[],
    isAsk: boolean,
    add: (code: SdexFinding['code'], severity: SdexFinding['severity'], message: string) => void,
  ): void {
    const crossing = opposite.filter((other) => {
      const order = isAsk
        ? comparePrices(other.price, offer.price)
        : comparePrices(offer.price, other.price);
      // An arriving passive offer does not take an equal price; any other offer does.
      return order > 0n || (order === 0n && !offer.passive);
    });
    const own = crossing.find((other) => other.seller === offer.seller);
    if (own) {
      add('SELF_CROSSING', 'high', `crosses ${own.label} from the same account ${offer.seller}`);
    } else if (crossing[0]) {
      add('CROSSED_BOOK', 'high', `bid meets or exceeds ask against ${crossing[0].label}`);
    }
  }

  private summarize(book: Book, findings: SdexFinding[]): SdexBookReport {
    const bid = best(book.bids, 'bids');
    const ask = best(book.asks, 'asks');
    const name = `${book.base}/${book.quote}`;
    const report: SdexBookReport = {
      base: book.base,
      quote: book.quote,
      ...(bid ? { bestBid: `${bid.price.n}/${bid.price.d}` } : {}),
      ...(ask ? { bestAsk: `${ask.price.n}/${ask.price.d}` } : {}),
    };
    if (!bid || !ask) {
      findings.push({
        code: 'ONE_SIDED_BOOK',
        severity: 'info',
        message: `${name}: only ${bid ? 'bids' : 'asks'} are quoted, so there is no spread`,
      });
      return report;
    }
    const spread = spreadBps(bid.price, ask.price);
    report.spreadBps = Number(
      spread.n > 0n ? (spread.n + spread.d - 1n) / spread.d : spread.n / spread.d,
    );
    const limit = this.options.maxSpreadBps;
    if (limit !== undefined && spread.n > BigInt(limit) * spread.d) {
      findings.push({
        code: 'SPREAD_EXCEEDED',
        severity: 'high',
        message: `${name}: spread of ${report.spreadBps} bps exceeds the ${limit} bps limit`,
      });
    }
    return report;
  }
}

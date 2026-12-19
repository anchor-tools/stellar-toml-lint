import { describe, expect, it } from 'vitest';
import {
  OrderbookLiquidityAnalyzer,
  analyzeOrderbookSnapshot,
  auditOrderbook,
} from '../src/horizon/orderbookAnalyzer.js';

const ISSUER = 'GAZ3V7WDE3TADF6UQWU3TAWQPVSW6ZV3NCCW6A7UN6HUDI5WXPMLQDFY';
const USDC = 'GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN';

function book(bidPrice: string, askPrice: string, bidAmount = '10000', askAmount = '10000') {
  return {
    bids: [{ price: bidPrice, amount: bidAmount }],
    asks: [{ price: askPrice, amount: askAmount }],
  };
}

describe('analyzeOrderbookSnapshot', () => {
  it('classifies a deep, tight two-sided book as Healthy', () => {
    const report = analyzeOrderbookSnapshot(book('0.999', '1.001'), {
      asset: { code: 'USD', issuer: ISSUER },
      quote: { code: 'XLM', native: true },
      advertisedStatus: 'live',
    });
    expect(report.health).toBe('Healthy');
    expect(report.asset).toBe(`USD:${ISSUER}`);
    expect(report.quote).toBe('XLM');
    expect(report.advertisedStatus).toBe('live');
    expect(report.bestBid).toBe(0.999);
    expect(report.bestAsk).toBe(1.001);
    expect(report.midPrice).toBe(1);
    expect(report.spreadBps).toBe(20);
    expect(report.depth.within1Pct.bidQuote).toBeGreaterThan(9000);
    expect(report.depth.within1Pct.askQuote).toBeGreaterThan(9000);
    expect(report.depth.within2Pct.bidQuote).toBeGreaterThan(0);
    expect(report.depth.within5Pct.askQuote).toBeGreaterThan(0);
    expect(report.vwapSlippage).toHaveLength(4);
    expect(report.vwapSlippage.every((entry) => entry.fillable)).toBe(true);
    expect(report.reasons).toEqual([]);
  });

  it('handles price_r levels, ordering, and multi-level VWAP walks', () => {
    const report = analyzeOrderbookSnapshot(
      {
        bids: [
          { price_r: { n: 99, d: 100 }, amount: '5' },
          { price: '0.995', amount: '100' },
        ],
        asks: [
          { price_r: { n: 101, d: 100 }, amount: '5' },
          { price: '1.005', amount: '100' },
        ],
      },
      { standardOrderSizes: [10], minDepthQuote: '1' },
    );
    expect(report.health).toBe('Healthy');
    expect(report.bestBid).toBe(0.995);
    expect(report.bestAsk).toBe(1.005);
    expect(report.vwapSlippage.find((v) => v.side === 'buy')?.vwap).toBeGreaterThan(
      report.midPrice ?? 0,
    );
  });

  it('classifies a wide spread book as Thin', () => {
    const report = analyzeOrderbookSnapshot(book('0.9', '1.1'), {
      standardOrderSizes: [10],
    });
    expect(report.health).toBe('Thin');
    expect(report.spreadBps).toBe(2000);
    expect(report.reasons.join(' ')).toContain('spread');
  });

  it('classifies a shallow book as Thin', () => {
    const report = analyzeOrderbookSnapshot(book('1', '1', '1', '1'), {
      standardOrderSizes: [1],
    });
    expect(report.health).toBe('Thin');
    expect(report.reasons.join(' ')).toContain('Top-of-book depth');
  });

  it('classifies an unfillable standard order as Thin', () => {
    const report = analyzeOrderbookSnapshot(book('1', '1', '10', '10'), {
      standardOrderSizes: [100],
      minDepthQuote: '0',
      maxSpreadBps: 10000,
    });
    expect(report.health).toBe('Thin');
    expect(report.reasons.join(' ')).toContain('cannot be fully filled');
    expect(report.vwapSlippage.every((entry) => !entry.fillable)).toBe(true);
  });

  it('classifies an empty book cleanly without NaN', () => {
    const report = analyzeOrderbookSnapshot({ bids: [], asks: [] });
    expect(report.health).toBe('Empty');
    expect(report.bestBid).toBeNull();
    expect(report.spreadBps).toBeNull();
    expect(report.midPrice).toBeNull();
    expect(report.vwapSlippage.every((entry) => entry.vwap === null)).toBe(true);
  });

  it('classifies a one-sided bid-only book', () => {
    const report = analyzeOrderbookSnapshot(
      { bids: [{ price: '1', amount: '100' }], asks: [] },
      { advertisedStatus: 'live' },
    );
    expect(report.health).toBe('One-Sided');
    expect(report.bestBid).toBe(1);
    expect(report.bestAsk).toBeNull();
    expect(report.advertisedStatus).toBe('live');
    expect(report.reasons.join(' ')).toContain('no asks');
  });

  it('classifies an ask-only book without advertised status', () => {
    const report = analyzeOrderbookSnapshot({ bids: [], asks: [{ price: '1', amount: '100' }] });
    expect(report.health).toBe('One-Sided');
    expect(report.bestBid).toBeNull();
    expect(report.bestAsk).toBe(1);
    expect(report.advertisedStatus).toBeUndefined();
  });

  it('classifies an ask sell wall as One-Sided', () => {
    const report = analyzeOrderbookSnapshot(book('1', '1', '10', '1000'), {
      standardOrderSizes: [1],
      minDepthQuote: '0',
    });
    expect(report.health).toBe('One-Sided');
    expect(report.reasons.join(' ')).toContain('sell wall');
  });

  it('classifies dominant bid depth as One-Sided', () => {
    const report = analyzeOrderbookSnapshot(book('1', '1', '1000', '10'), {
      standardOrderSizes: [1],
      minDepthQuote: '0',
    });
    expect(report.health).toBe('One-Sided');
    expect(report.reasons.join(' ')).toContain('Bid-side depth dominates');
  });

  it('ignores malformed, zero, and out-of-band levels without NaN', () => {
    const report = analyzeOrderbookSnapshot(
      {
        bids: [
          { price: '0', amount: '1' },
          { price: 'bad', amount: '1' },
          { price: '1', amount: 'bad' },
          { price_r: { n: 1, d: 0 }, amount: '1' },
          { amount: '1' },
          { price: '0.1', amount: '1000' },
        ],
        asks: [
          { price: '1', amount: '10' },
          { price: '10', amount: '10' },
          { price: '0.000000000000000001', amount: '10' },
        ],
      },
      { standardOrderSizes: [1], minDepthQuote: '0' },
    );
    expect(Number.isFinite(report.spreadBps ?? 0)).toBe(true);
    expect(report.health).toBe('Thin');
  });

  it('handles missing bid/ask arrays and empty order sizes', () => {
    const report = analyzeOrderbookSnapshot({}, { standardOrderSizes: [] });
    expect(report.health).toBe('Empty');
    expect(report.vwapSlippage).toEqual([]);
  });

  it('rejects malformed standard order sizes and depth thresholds', () => {
    expect(() => analyzeOrderbookSnapshot(book('1', '1'), { standardOrderSizes: ['abc'] })).toThrow(
      'Invalid standard order size',
    );
    expect(() => analyzeOrderbookSnapshot(book('1', '1'), { minDepthQuote: 'x' })).toThrow(
      'Invalid minDepthQuote',
    );
  });
});

describe('OrderbookLiquidityAnalyzer', () => {
  const doc = {
    NETWORK_PASSPHRASE: 'Test SDF Network ; September 2015',
    HORIZON_URL: 'https://horizon.example.com/',
    CURRENCIES: [
      { code: 'USD', issuer: ISSUER, status: 'live' },
      { code: 'USDC', issuer: USDC, status: 'live' },
      { code: 'LONGCODE', issuer: ISSUER, status: 'dead' },
      { code: 'SKIP' },
      { code: 'TOMLONLY', toml: 'https://example.com/x.toml' },
    ],
  };

  function fetchReturning(body: unknown, status = 200): typeof fetch {
    return (async () =>
      new Response(JSON.stringify(body), {
        status,
        headers: { 'content-type': 'application/json' },
      })) as unknown as typeof fetch;
  }

  it('analyzes offline snapshots and flags an illiquid live asset', async () => {
    const report = await auditOrderbook(doc, {
      snapshots: {
        [`USD:${ISSUER}`]: { bids: [], asks: [] },
        [`USDC:${USDC}`]: book('0.999', '1.001'),
        LONGCODE: book('1', '1'),
      },
    });
    expect(report.ok).toBe(false);
    expect(report.assets.map((a) => a.asset)).toEqual([
      `USD:${ISSUER}`,
      `USDC:${USDC}`,
      `LONGCODE:${ISSUER}`,
    ]);
    expect(report.findings).toHaveLength(1);
    expect(report.findings[0]).toMatchObject({
      code: 'orderbook/illiquid-live-asset',
      asset: `USD:${ISSUER}`,
    });
    expect(report.assets.find((a) => a.asset === `USDC:${USDC}`)?.health).toBe('Healthy');
  });

  it('fetches Horizon orderbooks with the correct asset parameters', async () => {
    const urls: string[] = [];
    const fetchImpl = (async (input: string | URL | Request) => {
      const url = input.toString();
      urls.push(url);
      return new Response(JSON.stringify(book('0.999', '1.001')), {
        status: 200,
        headers: { 'content-type': 'application/json' },
      });
    }) as unknown as typeof fetch;

    const report = await auditOrderbook(
      {
        CURRENCIES: [{ code: 'LONGCODE', issuer: ISSUER, status: 'live' }],
      },
      { fetchImpl, quote: `USDC:${USDC}` },
    );
    expect(report.ok).toBe(true);
    expect(urls[0]).toContain('selling_asset_type=credit_alphanum12');
  });

  it('supports explicit quote issuers and currency-declared quotes', async () => {
    const urls: string[] = [];
    const fetchImpl = (async (input: string | URL | Request) => {
      urls.push(input.toString());
      return new Response(JSON.stringify(book('0.999', '1.001')), {
        status: 200,
        headers: { 'content-type': 'application/json' },
      });
    }) as unknown as typeof fetch;

    const explicit = await auditOrderbook(
      {
        HORIZON_URL: 'https://horizon.example.com',
        CURRENCIES: [{ code: 'LONGCODE', issuer: ISSUER, status: 'live' }],
      },
      { fetchImpl, quote: `USDC:${USDC}` },
    );
    expect(explicit.ok).toBe(true);
    expect(urls[0]).toContain('selling_asset_type=credit_alphanum12');
    expect(urls[0]).toContain('buying_asset_type=credit_alphanum4');
    expect(urls[0]).toContain('buying_asset_code=USDC');

    const declared = await auditOrderbook(
      {
        CURRENCIES: [
          { code: 'USD', issuer: ISSUER, status: 'live' },
          { code: 'USDC', issuer: USDC, status: 'live' },
        ],
      },
      {
        fetchImpl,
        quote: 'USDC',
        snapshots: { [`USDC:${USDC}`]: book('1', '1') },
      },
    );
    expect(declared.ok).toBe(true);
    expect(urls.some((url) => url.includes('buying_asset_code=USDC'))).toBe(true);
  });

  it('supports quote object options and default native quoting', async () => {
    const report = await auditOrderbook(
      { CURRENCIES: [{ code: 'USD', issuer: ISSUER, status: 'live' }] },
      {
        quote: { code: 'USDC', issuer: USDC },
        snapshots: { USD: book('0.999', '1.001') },
      },
    );
    expect(report.ok).toBe(true);
    expect(report.assets[0]?.quote).toBe(`USDC:${USDC}`);

    const nativeQuote = await auditOrderbook(
      { CURRENCIES: [{ code: 'USD', issuer: ISSUER, status: 'live' }] },
      {
        quote: { code: 'XLM' },
        snapshots: { USD: book('0.999', '1.001') },
      },
    );
    expect(nativeQuote.assets[0]?.quote).toBe('XLM');
  });

  it('throws when a custom quote is not declared in stellar.toml', async () => {
    await expect(
      auditOrderbook(
        { CURRENCIES: [{ code: 'USD', issuer: ISSUER, status: 'live' }] },
        { quote: 'EUR' },
      ),
    ).rejects.toThrow('not declared');
  });

  it('throws when Horizon returns a non-OK status', async () => {
    await expect(
      auditOrderbook(
        { CURRENCIES: [{ code: 'USD', issuer: ISSUER, status: 'live' }] },
        { fetchImpl: fetchReturning({}, 503) },
      ),
    ).rejects.toThrow('HTTP 503');
  });

  it('defaults to testnet Horizon and handles a missing CURRENCIES list', async () => {
    const testnet = await auditOrderbook({
      NETWORK_PASSPHRASE: 'Test SDF Network ; September 2015',
    });
    expect(testnet.horizonUrl).toBe('https://horizon-testnet.stellar.org');
    expect(testnet.assets).toEqual([]);
  });

  it('supports setFetchImpl and direct analyze options', async () => {
    const analyzer = new OrderbookLiquidityAnalyzer({
      quote: 'XLM',
      standardOrderSizes: [10],
      minDepthQuote: '1',
      maxSpreadBps: 500,
    });
    analyzer.setFetchImpl(
      (async () =>
        new Response(JSON.stringify({ bids: undefined, asks: undefined }), {
          status: 200,
        })) as unknown as typeof fetch,
    );
    const report = await analyzer.analyze({
      CURRENCIES: [{ code: 'USD', issuer: ISSUER, status: 'live' }],
    });
    expect(report.assets[0]?.health).toBe('Empty');
  });
});

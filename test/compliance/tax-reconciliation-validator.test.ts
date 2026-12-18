import { describe, expect, it } from 'vitest';
import { Keypair } from '@stellar/stellar-base';
import {
  TaxReconciliationValidator,
  isCanonicalStellarAsset,
  parseReconciliationCsv,
  parseStrictUtcTimestamp,
} from '../../src/index.js';

const ISSUER_A = Keypair.random().publicKey();
const ISSUER_B = Keypair.random().publicKey();
const USDC = `USDC:${ISSUER_A}`;
const EURC = `EURC:${ISSUER_A}`;
const SPOOF_USDC = `USDC:${ISSUER_B}`;
const UNKNOWN_ASSET = `FOO:${ISSUER_B}`;

describe('TaxReconciliationValidator helpers', () => {
  it('validates strict UTC timestamps and canonical Stellar assets', () => {
    expect(parseStrictUtcTimestamp('2026-01-15T10:30:00Z').iso).toBe('2026-01-15T10:30:00Z');
    expect(() => parseStrictUtcTimestamp('')).toThrow();
    expect(() => parseStrictUtcTimestamp('2026-01-15T10:30:00+02:00')).toThrow();
    expect(() => parseStrictUtcTimestamp('2026-02-30T10:30:00Z')).toThrow();

    expect(isCanonicalStellarAsset('native')).toBe(true);
    expect(isCanonicalStellarAsset(USDC)).toBe(true);
    expect(isCanonicalStellarAsset('USDC')).toBe(false);
    expect(isCanonicalStellarAsset(`TOOLONGASSETCODE:${ISSUER_A}`)).toBe(false);
    expect(isCanonicalStellarAsset('USDC:INVALID_ISSUER')).toBe(false);
  });

  it('parses RFC-4180 CSV with quotes and escaped quotes', () => {
    const rows = parseReconciliationCsv('a,b\r\n"hello, ""world""",123\r\n\r\nplain,456');
    expect(rows).toEqual([
      { a: 'hello, "world"', b: '123' },
      { a: 'plain', b: '456' },
    ]);
    expect(parseReconciliationCsv('header_only')).toEqual([]);
    expect(() => parseReconciliationCsv('a,b\n"unterminated')).toThrow();
  });
});

describe('TaxReconciliationValidator', () => {
  it('reconciles FIFO vs LIFO vs HIFO vs SPEC_ID lot matching with exact BigInt cost basis', () => {
    const ledger = [
      {
        timestamp: '2026-01-01T00:00:00Z',
        ledger_sequence: 100,
        operation_index: 1,
        type: 'acquisition',
        asset: USDC,
        quantity: '10',
        cost_basis: '10',
        fee_asset: 'native',
        fee_amount: '0.00001',
        valuation_currency: 'USD',
        lot_id: 'lot-cheap',
      },
      {
        timestamp: '2026-01-02T00:00:00Z',
        ledger_sequence: 200,
        operation_index: 1,
        type: 'buy',
        asset: USDC,
        quantity: '10',
        cost_basis: '30',
        fee_asset: 'native',
        fee_amount: '0.00001',
        valuation_currency: 'USD',
        lot_id: 'lot-expensive',
      },
      {
        timestamp: '2026-01-03T00:00:00Z',
        ledger_sequence: 300,
        operation_index: 1,
        type: 'disposal',
        asset: USDC,
        quantity: '10',
        proceeds: '25',
        fee_asset: 'native',
        fee_amount: '0.00001',
        valuation_currency: 'USD',
        lot_id: 'lot-expensive',
      },
    ];

    const fifo = new TaxReconciliationValidator({ method: 'FIFO' }).validate(ledger);
    expect(fifo.ok).toBe(true);
    expect(fifo.assetSummaries[USDC]?.realizedCostBasis).toBe('10');
    expect(fifo.assetSummaries[USDC]?.realizedGainLoss).toBe('15');
    expect(fifo.assetSummaries[USDC]?.endingBalanceStroops).toBe('100000000');

    const lifo = new TaxReconciliationValidator({ method: 'LIFO' }).validate(ledger);
    expect(lifo.ok).toBe(true);
    expect(lifo.assetSummaries[USDC]?.realizedCostBasis).toBe('30');
    expect(lifo.assetSummaries[USDC]?.realizedGainLoss).toBe('-5');

    const hifo = new TaxReconciliationValidator({ method: 'HIFO' }).validate(ledger);
    expect(hifo.ok).toBe(true);
    expect(hifo.assetSummaries[USDC]?.realizedCostBasis).toBe('30');

    const spec = new TaxReconciliationValidator({ method: 'SPEC_ID' }).validate(ledger);
    expect(spec.ok).toBe(true);
    expect(spec.assetSummaries[USDC]?.realizedCostBasis).toBe('30');
  });

  it('deterministically sorts same-timestamp transactions by ledger_sequence and operation_index', () => {
    // Disposal appears BEFORE acquisition in input array, but has higher operation_index at same timestamp
    const outOfOrder = [
      {
        timestamp: '2026-01-01T12:00:00Z',
        ledger_sequence: 500,
        operation_index: 2,
        type: 'sell',
        asset: 'native',
        quantity: '5',
        proceeds: '10',
        fee_asset: 'native',
        fee_amount: '0.00001',
        valuation_currency: 'USD',
      },
      {
        timestamp: '2026-01-01T12:00:00Z',
        ledger_sequence: 500,
        operation_index: 1,
        type: 'transfer_in',
        asset: 'native',
        quantity: '10',
        cost_basis: '8',
        fee_asset: 'native',
        fee_amount: '0.00001',
        valuation_currency: 'USD',
      },
    ];
    const report = new TaxReconciliationValidator({ method: 'FIFO' }).validate(outOfOrder);
    expect(report.ok).toBe(true);
    expect(report.unmatchedDisposals).toEqual([]);
    // 10 - 0.00001 (acq fee) - 5 (disposal) - 0.00001 (disp fee) = 4.99998 = 49999800 stroops
    expect(report.assetSummaries.native?.endingBalanceStroops).toBe('49999800');
  });

  it('handles multi-asset trades, explicit fee transactions, and negative-inventory detection', () => {
    const trades = [
      {
        timestamp: '2026-01-01T00:00:00Z',
        ledger_sequence: 1,
        operation_index: 0,
        type: 'acquisition',
        asset: USDC,
        quantity: '100',
        cost_basis: '100',
        fee_asset: USDC,
        fee_amount: '1',
        valuation_currency: 'USD',
      },
      {
        timestamp: '2026-01-02T00:00:00Z',
        ledger_sequence: 2,
        operation_index: 0,
        type: 'trade',
        asset: USDC,
        quantity: '50',
        acquired_asset: EURC,
        acquired_quantity: '45',
        proceeds: '50',
        fee_asset: USDC,
        fee_amount: '0.5',
        valuation_currency: 'USD',
      },
      {
        timestamp: '2026-01-03T00:00:00Z',
        ledger_sequence: 3,
        operation_index: 0,
        type: 'fee',
        asset: EURC,
        quantity: '5',
        fee_asset: EURC,
        fee_amount: '0',
        valuation_currency: 'USD',
      },
      {
        timestamp: '2026-01-04T00:00:00Z',
        ledger_sequence: 4,
        operation_index: 0,
        type: 'transfer_out',
        asset: EURC,
        quantity: '50', // Only 40 left -> 10 shortfall!
        proceeds: '55',
        fee_asset: 'native',
        fee_amount: '0',
        valuation_currency: 'USD',
      },
    ];

    const report = new TaxReconciliationValidator({ method: 'FIFO' }).validate(trades);
    expect(report.ok).toBe(false);
    expect(report.unmatchedDisposals).toHaveLength(1);
    expect(report.unmatchedDisposals[0]).toMatchObject({
      asset: EURC,
      shortfallStroops: '100000000',
    });
    expect(report.findings).toContainEqual(
      expect.objectContaining({
        rule: 'tax/negative-inventory',
        severity: 'critical',
      }),
    );
  });

  it('cross-checks Stellar asset issuers against stellar.toml [[CURRENCIES]]', () => {
    const validator = new TaxReconciliationValidator({
      method: 'FIFO',
      stellarToml: {
        CURRENCIES: [{ code: 'USDC', issuer: ISSUER_A }],
      },
    });
    const report = validator.validate({
      transactions: [
        {
          timestamp: '2026-01-01T00:00:00Z',
          type: 'acquisition',
          asset: SPOOF_USDC,
          quantity: '10',
          cost_basis: '10',
          fee_asset: UNKNOWN_ASSET,
          fee_amount: '0',
          valuation_currency: 'USD',
        },
      ],
    });
    expect(report.ok).toBe(false);
    expect(report.findings).toContainEqual(
      expect.objectContaining({
        rule: 'tax/spoofed-asset-issuer',
        severity: 'critical',
      }),
    );
    expect(report.findings).toContainEqual(
      expect.objectContaining({
        rule: 'tax/unrecognized-asset',
        severity: 'warning',
      }),
    );
  });

  it('parses CSV exports and embedded stellar_toml objects', () => {
    const csv = [
      'timestamp,ledger_sequence,operation_index,type,asset,quantity,cost_basis,fee_asset,fee_amount,valuation_currency',
      `2026-01-01T00:00:00Z,10,0,acquisition,${USDC},25,25,native,0.00001,USD`,
    ].join('\n');
    const report = new TaxReconciliationValidator().validate(csv);
    expect(report.ok).toBe(true);
    expect(report.transactionCount).toBe(1);

    const badCsv = new TaxReconciliationValidator().validate('a,b\n"unclosed');
    expect(badCsv.ok).toBe(false);
    expect(badCsv.findings[0]?.rule).toBe('tax/invalid-csv');

    const embedded = new TaxReconciliationValidator().validate({
      stellar_toml: { CURRENCIES: [{ code: 'USDC', issuer: ISSUER_A }] },
      transactions: [
        {
          timestamp: '2026-01-01T00:00:00Z',
          type: 'acquisition',
          asset: USDC,
          quantity: '10',
          cost_basis: '10',
          fee_asset: 'native',
          fee_amount: '0',
          valuation_currency: 'USD',
        },
      ],
    });
    expect(embedded.ok).toBe(true);
  });

  it('reports all CARF schema validation errors and rejects invalid methods', () => {
    expect(() => new TaxReconciliationValidator({ method: 'BAD' as never })).toThrow();
    expect(() => new TaxReconciliationValidator().validate([], 'BAD' as never)).toThrow();
    expect(new TaxReconciliationValidator().validate(null).ok).toBe(false);
    expect(new TaxReconciliationValidator().validate({ transactions: 'bad' }).ok).toBe(false);

    const report = new TaxReconciliationValidator({ method: 'SPEC_ID' }).validate([
      'not-an-object',
      {
        timestamp: '2026-01-01T00:00:00+01:00',
        ledger_sequence: -1,
        operation_index: 'bad',
        type: 'unknown_type',
        asset: 'BAD_ASSET',
        quantity: '-5',
        fee_asset: '',
        fee_amount: '',
        valuation_currency: 'INVALID',
        cost_basis: '-1',
        proceeds: '0.00000001',
      },
      {
        timestamp: '2026-01-01T00:00:00Z',
        type: 'trade',
        asset: 'native',
        quantity: '1',
        acquired_asset: 'BAD',
        acquired_quantity: '0',
        fee_asset: 'native',
        fee_amount: '-1',
        valuation_currency: 'USD',
      },
    ]);
    expect(report.ok).toBe(false);
    const rules = report.findings.map((f) => f.rule);
    expect(rules).toContain('tax/invalid-transaction');
    expect(rules).toContain('tax/invalid-timestamp');
    expect(rules).toContain('tax/invalid-ledger-sequence');
    expect(rules).toContain('tax/invalid-operation-index');
    expect(rules).toContain('tax/invalid-type');
    expect(rules).toContain('tax/invalid-asset-id');
    expect(rules).toContain('tax/invalid-quantity');
    expect(rules).toContain('tax/missing-fee-attribution');
    expect(rules).toContain('tax/invalid-valuation-currency');
    expect(rules).toContain('tax/invalid-cost-basis');
    expect(rules).toContain('tax/invalid-proceeds');
    expect(rules).toContain('tax/invalid-fee-amount');
    expect(rules).toContain('tax/missing-lot-id');
  });

  it('handles HIFO tie-breaking and partial lot consumption across multiple lots', () => {
    const txs = [
      {
        timestamp: '2026-01-01T00:00:00Z',
        ledger_sequence: 1,
        operation_index: 0,
        type: 'acquisition',
        asset: USDC,
        quantity: '10',
        cost_basis: '20', // unit cost 2
        fee_asset: 'native',
        fee_amount: '0',
        valuation_currency: 'USD',
      },
      {
        timestamp: '2026-01-02T00:00:00Z',
        ledger_sequence: 2,
        operation_index: 0,
        type: 'acquisition',
        asset: USDC,
        quantity: '10',
        cost_basis: '20', // same unit cost 2 (tie-break by acquiredAt)
        fee_asset: 'native',
        fee_amount: '0',
        valuation_currency: 'USD',
      },
      {
        timestamp: '2026-01-03T00:00:00Z',
        ledger_sequence: 3,
        operation_index: 0,
        type: 'disposal',
        asset: USDC,
        quantity: '15',
        proceeds: '40',
        fee_asset: 'native',
        fee_amount: '0',
        valuation_currency: 'USD',
      },
    ];
    const report = new TaxReconciliationValidator({ method: 'HIFO' }).validate(txs);
    expect(report.ok).toBe(true);
    expect(report.assetSummaries[USDC]?.realizedCostBasis).toBe('30');
    expect(report.assetSummaries[USDC]?.endingBalanceStroops).toBe('50000000');
  });
});

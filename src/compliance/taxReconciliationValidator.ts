import { StrKey } from '@stellar/stellar-base';
import { errorMessage, isoDate, record } from './common.js';
import type { ComplianceFinding } from './common.js';
import {
  STROOP_DECIMALS,
  exactToStroops,
  formatStroops,
  parseExactDecimal,
} from './feeBoundaryAnalyzer.js';

export const LOT_METHODS = ['FIFO', 'LIFO', 'HIFO', 'SPEC_ID'] as const;
export type LotMethod = (typeof LOT_METHODS)[number];

/** Comprehensive embedded ISO 4217 active fiat valuation currency codes. */
export const ISO4217_CURRENCIES: ReadonlySet<string> = new Set([
  'AED',
  'AFN',
  'ALL',
  'AMD',
  'ANG',
  'AOA',
  'ARS',
  'AUD',
  'AWG',
  'AZN',
  'BAM',
  'BBD',
  'BDT',
  'BGN',
  'BHD',
  'BIF',
  'BMD',
  'BND',
  'BOB',
  'BRL',
  'BSD',
  'BTN',
  'BWP',
  'BYN',
  'BZD',
  'CAD',
  'CDF',
  'CHF',
  'CLP',
  'CNY',
  'COP',
  'CRC',
  'CUP',
  'CVE',
  'CZK',
  'DJF',
  'DKK',
  'DOP',
  'DZD',
  'EGP',
  'ERN',
  'ETB',
  'EUR',
  'FJD',
  'FKP',
  'GBP',
  'GEL',
  'GHS',
  'GIP',
  'GMD',
  'GNF',
  'GTQ',
  'GYD',
  'HKD',
  'HNL',
  'HTG',
  'HUF',
  'IDR',
  'ILS',
  'INR',
  'IQD',
  'IRR',
  'ISK',
  'JMD',
  'JOD',
  'JPY',
  'KES',
  'KGS',
  'KHR',
  'KMF',
  'KPW',
  'KRW',
  'KWD',
  'KYD',
  'KZT',
  'LAK',
  'LBP',
  'LKR',
  'LRD',
  'LSL',
  'LYD',
  'MAD',
  'MDL',
  'MGA',
  'MKD',
  'MMK',
  'MNT',
  'MOP',
  'MRU',
  'MUR',
  'MVR',
  'MWK',
  'MXN',
  'MYR',
  'MZN',
  'NAD',
  'NGN',
  'NIO',
  'NOK',
  'NPR',
  'NZD',
  'OMR',
  'PAB',
  'PEN',
  'PGK',
  'PHP',
  'PKR',
  'PLN',
  'PYG',
  'QAR',
  'RON',
  'RSD',
  'RUB',
  'RWF',
  'SAR',
  'SBD',
  'SCR',
  'SDG',
  'SEK',
  'SGD',
  'SHP',
  'SLE',
  'SOS',
  'SRD',
  'SSP',
  'STN',
  'SVC',
  'SYP',
  'SZL',
  'THB',
  'TJS',
  'TMT',
  'TND',
  'TOP',
  'TRY',
  'TTD',
  'TWD',
  'TZS',
  'UAH',
  'UGX',
  'USD',
  'UYU',
  'UZS',
  'VES',
  'VND',
  'VUV',
  'WST',
  'XAF',
  'XCD',
  'XOF',
  'XPF',
  'YER',
  'ZAR',
  'ZMW',
  'ZWL',
]);

export interface TaxReconciliationOptions {
  method?: LotMethod;
  stellarToml?: Record<string, unknown>;
  deductAllFeesFromInventory?: boolean;
}

export interface AssetReconciliationSummary {
  acquiredStroops: string;
  disposedStroops: string;
  feeStroops: string;
  endingBalanceStroops: string;
  realizedCostBasis: string;
  realizedProceeds: string;
  realizedGainLoss: string;
}

export interface UnmatchedDisposal {
  index: number;
  timestamp: string;
  asset: string;
  shortfallStroops: string;
}

export interface TaxReconciliationReport {
  ok: boolean;
  method: LotMethod;
  transactionCount: number;
  assetSummaries: Record<string, AssetReconciliationSummary>;
  unmatchedDisposals: UnmatchedDisposal[];
  findings: ComplianceFinding[];
}

type NormalizedTxType = 'acquisition' | 'disposal' | 'trade' | 'fee';

interface ParsedTx {
  originalIndex: number;
  timestamp: string;
  timestampMs: number;
  ledgerSequence: number;
  operationIndex: number;
  type: NormalizedTxType;
  asset: string;
  quantityStroops: bigint;
  feeAsset: string;
  feeAmountStroops: bigint;
  valuationCurrency: string;
  costBasisStroops: bigint;
  proceedsStroops: bigint;
  lotId: string | null;
  acquiredAsset: string | null;
  acquiredQuantityStroops: bigint | null;
}

interface InventoryLot {
  lotId: string;
  acquiredAt: number;
  ledgerSequence: number;
  operationIndex: number;
  originalStroops: bigint;
  remainingStroops: bigint;
  totalCostBasisStroops: bigint;
}

interface MutableAssetSummary {
  acquiredStroops: bigint;
  disposedStroops: bigint;
  feeStroops: bigint;
  realizedCostBasisStroops: bigint;
  realizedProceedsStroops: bigint;
}

/** Validate strict UTC ISO-8601 timestamp (must end with `Z`). */
export function parseStrictUtcTimestamp(raw: unknown): { iso: string; ms: number } {
  if (typeof raw !== 'string' || raw.trim() === '') {
    throw new Error('Expected a nonempty UTC ISO-8601 timestamp');
  }
  const s = raw.trim();
  if (!/^\d{4}-\d{2}-\d{2}T(?:[01]\d|2[0-3]):[0-5]\d:[0-5]\d(?:\.\d{1,3})?Z$/.test(s)) {
    throw new Error('Timestamp must be strict UTC ISO-8601 ending in "Z"');
  }
  isoDate(s.slice(0, 10));
  return { iso: s, ms: Date.parse(s) };
}

/** Validate canonical Stellar asset identifier: `native` or `CODE:ISSUER`. */
export function isCanonicalStellarAsset(asset: string): boolean {
  if (asset === 'native') return true;
  const parts = asset.split(':');
  if (parts.length !== 2) return false;
  const [code, issuer] = parts as [string, string];
  if (!/^[A-Za-z0-9]{1,12}$/.test(code)) return false;
  return StrKey.isValidEd25519PublicKey(issuer);
}

/** Lightweight RFC-4180 CSV parser returning an array of row objects. */
export function parseReconciliationCsv(csv: string): Record<string, string>[] {
  const rows: string[][] = [];
  let row: string[] = [];
  let field = '';
  let inQuotes = false;

  for (let i = 0; i < csv.length; i++) {
    const ch = csv[i]!;
    if (inQuotes) {
      if (ch === '"') {
        if (csv[i + 1] === '"') {
          field += '"';
          i++;
        } else {
          inQuotes = false;
        }
      } else {
        field += ch;
      }
    } else if (ch === '"') {
      inQuotes = true;
    } else if (ch === ',') {
      row.push(field);
      field = '';
    } else if (ch === '\r' || ch === '\n') {
      if (ch === '\r' && csv[i + 1] === '\n') i++;
      row.push(field);
      if (row.some((cell) => cell.trim() !== '')) rows.push(row);
      row = [];
      field = '';
    } else {
      field += ch;
    }
  }
  if (inQuotes) throw new Error('Unterminated quoted field in CSV');
  row.push(field);
  if (row.some((cell) => cell.trim() !== '')) rows.push(row);

  if (rows.length < 2) return [];
  const headers = rows[0]!.map((h) => h.trim());
  return rows.slice(1).map((cells) => {
    const obj: Record<string, string> = {};
    for (let c = 0; c < headers.length; c++) {
      const key = headers[c]!;
      const val = (cells[c] ?? '').trim();
      if (val !== '') obj[key] = val;
    }
    return obj;
  });
}

function normalizeTxType(raw: unknown): NormalizedTxType | null {
  if (typeof raw !== 'string') return null;
  const lower = raw.trim().toLowerCase();
  if (lower === 'acquisition' || lower === 'buy' || lower === 'transfer_in') return 'acquisition';
  if (lower === 'disposal' || lower === 'sell' || lower === 'transfer_out') return 'disposal';
  if (lower === 'trade') return 'trade';
  if (lower === 'fee') return 'fee';
  return null;
}

function parseNonNegativeInt(raw: unknown, field: string): number {
  if (raw === undefined || raw === null || raw === '') return 0;
  const n = typeof raw === 'number' ? raw : typeof raw === 'string' ? Number(raw) : NaN;
  if (!Number.isInteger(n) || n < 0) {
    throw new Error(`${field} must be a non-negative integer`);
  }
  return n;
}

function parseStroopAmount(raw: unknown, field: string, allowZero: boolean): bigint {
  const dec = parseExactDecimal(raw);
  if (dec.scale > STROOP_DECIMALS) {
    throw new Error(`${field} exceeds 7-decimal stroop precision`);
  }
  const stroops = exactToStroops(dec);
  if (allowZero ? stroops < 0n : stroops <= 0n) {
    throw new Error(`${field} must be ${allowZero ? 'non-negative' : 'strictly positive'}`);
  }
  return stroops;
}

/**
 * OECD CARF / institutional tax reporting cost-basis and lot-matching
 * reconciliation validator using exact BigInt arithmetic.
 */
export class TaxReconciliationValidator {
  private readonly defaultMethod: LotMethod;
  private readonly stellarToml?: Record<string, unknown>;
  private readonly deductAllFees: boolean;

  constructor(options: TaxReconciliationOptions = {}) {
    const method = options.method ?? 'FIFO';
    if (!LOT_METHODS.includes(method)) {
      throw new Error(`Unsupported lot-matching method "${String(method)}"`);
    }
    this.defaultMethod = method;
    this.stellarToml = options.stellarToml;
    this.deductAllFees = options.deductAllFeesFromInventory ?? false;
  }

  validate(input: unknown, methodOverride?: LotMethod): TaxReconciliationReport {
    const method = methodOverride ?? this.defaultMethod;
    if (!LOT_METHODS.includes(method)) {
      throw new Error(`Unsupported lot-matching method "${String(method)}"`);
    }

    const findings: ComplianceFinding[] = [];
    const unmatchedDisposals: UnmatchedDisposal[] = [];
    const add = (
      rule: string,
      path: string,
      message: string,
      severity: ComplianceFinding['severity'] = 'error',
    ): void => {
      findings.push({ rule: `tax/${rule}`, path, message, severity });
    };

    let rawItems: unknown[];
    let embeddedToml: Record<string, unknown> | undefined = this.stellarToml;

    if (typeof input === 'string') {
      try {
        rawItems = parseReconciliationCsv(input);
      } catch (error) {
        add('invalid-csv', '', errorMessage(error));
        return {
          ok: false,
          method,
          transactionCount: 0,
          assetSummaries: {},
          unmatchedDisposals,
          findings,
        };
      }
    } else if (Array.isArray(input)) {
      rawItems = input;
    } else {
      try {
        const obj = record(input);
        if (!Array.isArray(obj.transactions)) {
          add('invalid-input', 'transactions', 'Expected a transactions array');
          return {
            ok: false,
            method,
            transactionCount: 0,
            assetSummaries: {},
            unmatchedDisposals,
            findings,
          };
        }
        rawItems = obj.transactions;
        if (
          embeddedToml === undefined &&
          typeof obj.stellar_toml === 'object' &&
          obj.stellar_toml !== null &&
          !Array.isArray(obj.stellar_toml)
        ) {
          embeddedToml = obj.stellar_toml as Record<string, unknown>;
        }
      } catch (error) {
        add('invalid-input', '', errorMessage(error));
        return {
          ok: false,
          method,
          transactionCount: 0,
          assetSummaries: {},
          unmatchedDisposals,
          findings,
        };
      }
    }

    // Build stellar.toml declared currencies index if provided
    const declaredByCode = new Map<string, Set<string>>();
    if (embeddedToml) {
      const currencies = embeddedToml.CURRENCIES ?? embeddedToml.currencies;
      if (Array.isArray(currencies)) {
        for (const entry of currencies) {
          if (typeof entry === 'object' && entry !== null && !Array.isArray(entry)) {
            const cur = entry as Record<string, unknown>;
            if (typeof cur.code === 'string' && typeof cur.issuer === 'string') {
              let set = declaredByCode.get(cur.code);
              if (!set) {
                set = new Set<string>();
                declaredByCode.set(cur.code, set);
              }
              set.add(cur.issuer);
            }
          }
        }
      }
    }

    const checkTomlIssuer = (asset: string, path: string): void => {
      if (declaredByCode.size === 0 || asset === 'native') return;
      const [code, issuer] = asset.split(':') as [string, string];
      const knownIssuers = declaredByCode.get(code);
      if (!knownIssuers) {
        add(
          'unrecognized-asset',
          path,
          `Asset "${asset}" is not declared in stellar.toml [[CURRENCIES]]`,
          'warning',
        );
      } else if (!knownIssuers.has(issuer)) {
        add(
          'spoofed-asset-issuer',
          path,
          `Asset "${code}" has unrecognized issuer "${issuer}" that conflicts with stellar.toml [[CURRENCIES]]`,
          'critical',
        );
      }
    };

    const parsed: ParsedTx[] = [];
    for (const [index, raw] of rawItems.entries()) {
      const txPath = `transactions[${index}]`;
      let item: Record<string, unknown>;
      try {
        item = record(raw);
      } catch (error) {
        add('invalid-transaction', txPath, errorMessage(error));
        continue;
      }

      let valid = true;

      // 1. Strict UTC ISO-8601 timestamp
      let tsIso = '';
      let tsMs = 0;
      try {
        const ts = parseStrictUtcTimestamp(item.timestamp);
        tsIso = ts.iso;
        tsMs = ts.ms;
      } catch (error) {
        add('invalid-timestamp', `${txPath}.timestamp`, errorMessage(error));
        valid = false;
      }

      // 2. Ledger sequence & operation index
      let ledgerSequence = 0;
      let operationIndex = 0;
      try {
        ledgerSequence = parseNonNegativeInt(item.ledger_sequence, 'ledger_sequence');
      } catch (error) {
        add('invalid-ledger-sequence', `${txPath}.ledger_sequence`, errorMessage(error));
        valid = false;
      }
      try {
        operationIndex = parseNonNegativeInt(item.operation_index, 'operation_index');
      } catch (error) {
        add('invalid-operation-index', `${txPath}.operation_index`, errorMessage(error));
        valid = false;
      }

      // 3. Transaction type
      const txType = normalizeTxType(item.type);
      if (!txType) {
        add(
          'invalid-type',
          `${txPath}.type`,
          'Expected transaction type: acquisition, disposal, trade, fee, buy, sell, transfer_in, or transfer_out',
        );
        valid = false;
      }

      // 4. Canonical Stellar asset ID
      const asset = typeof item.asset === 'string' ? item.asset.trim() : '';
      if (!isCanonicalStellarAsset(asset)) {
        add(
          'invalid-asset-id',
          `${txPath}.asset`,
          `Invalid Stellar asset identifier "${String(item.asset ?? '')}"; expected "native" or "CODE:ISSUER"`,
        );
        valid = false;
      } else {
        checkTomlIssuer(asset, `${txPath}.asset`);
      }

      // 5. Quantity
      let quantityStroops = 0n;
      try {
        quantityStroops = parseStroopAmount(item.quantity, 'quantity', false);
      } catch (error) {
        add('invalid-quantity', `${txPath}.quantity`, errorMessage(error));
        valid = false;
      }

      // 6. Explicit fee attribution (fee_asset + fee_amount)
      const feeAsset = typeof item.fee_asset === 'string' ? item.fee_asset.trim() : '';
      if (!feeAsset || !isCanonicalStellarAsset(feeAsset)) {
        add(
          'missing-fee-attribution',
          `${txPath}.fee_asset`,
          'Explicit canonical Stellar fee_asset is required for CARF reconciliation',
        );
        valid = false;
      } else {
        checkTomlIssuer(feeAsset, `${txPath}.fee_asset`);
      }

      let feeAmountStroops = 0n;
      if (item.fee_amount === undefined || item.fee_amount === null || item.fee_amount === '') {
        add(
          'missing-fee-attribution',
          `${txPath}.fee_amount`,
          'Explicit fee_amount is required for CARF reconciliation',
        );
        valid = false;
      } else {
        try {
          feeAmountStroops = parseStroopAmount(item.fee_amount, 'fee_amount', true);
        } catch (error) {
          add('invalid-fee-amount', `${txPath}.fee_amount`, errorMessage(error));
          valid = false;
        }
      }

      // 7. Valuation fiat currency (ISO 4217)
      const valuationCurrency =
        typeof item.valuation_currency === 'string' ? item.valuation_currency.trim() : '';
      if (!ISO4217_CURRENCIES.has(valuationCurrency)) {
        add(
          'invalid-valuation-currency',
          `${txPath}.valuation_currency`,
          `Invalid ISO 4217 valuation_currency "${String(item.valuation_currency ?? '')}"`,
        );
        valid = false;
      }

      // 8. Cost basis & proceeds
      let costBasisStroops = 0n;
      if (item.cost_basis !== undefined && item.cost_basis !== '') {
        try {
          costBasisStroops = parseStroopAmount(item.cost_basis, 'cost_basis', true);
        } catch (error) {
          add('invalid-cost-basis', `${txPath}.cost_basis`, errorMessage(error));
          valid = false;
        }
      }

      let proceedsStroops = 0n;
      if (item.proceeds !== undefined && item.proceeds !== '') {
        try {
          proceedsStroops = parseStroopAmount(item.proceeds, 'proceeds', true);
        } catch (error) {
          add('invalid-proceeds', `${txPath}.proceeds`, errorMessage(error));
          valid = false;
        }
      }

      // 9. Trade acquired leg
      let acquiredAsset: string | null = null;
      let acquiredQuantityStroops: bigint | null = null;
      if (txType === 'trade') {
        const acqAsset = typeof item.acquired_asset === 'string' ? item.acquired_asset.trim() : '';
        if (!isCanonicalStellarAsset(acqAsset)) {
          add(
            'invalid-asset-id',
            `${txPath}.acquired_asset`,
            `Invalid Stellar acquired_asset identifier "${String(item.acquired_asset ?? '')}"`,
          );
          valid = false;
        } else {
          acquiredAsset = acqAsset;
          checkTomlIssuer(acqAsset, `${txPath}.acquired_asset`);
        }
        try {
          acquiredQuantityStroops = parseStroopAmount(
            item.acquired_quantity,
            'acquired_quantity',
            false,
          );
        } catch (error) {
          add('invalid-quantity', `${txPath}.acquired_quantity`, errorMessage(error));
          valid = false;
        }
      }

      const lotId =
        typeof item.lot_id === 'string' && item.lot_id.trim() !== '' ? item.lot_id.trim() : null;
      if (method === 'SPEC_ID' && (txType === 'disposal' || txType === 'trade') && lotId === null) {
        add(
          'missing-lot-id',
          `${txPath}.lot_id`,
          'SPEC_ID lot-matching requires an explicit lot_id on disposals and trades',
        );
        valid = false;
      }

      if (valid && txType !== null) {
        parsed.push({
          originalIndex: index,
          timestamp: tsIso,
          timestampMs: tsMs,
          ledgerSequence,
          operationIndex,
          type: txType,
          asset,
          quantityStroops,
          feeAsset,
          feeAmountStroops,
          valuationCurrency,
          costBasisStroops,
          proceedsStroops,
          lotId,
          acquiredAsset,
          acquiredQuantityStroops,
        });
      }
    }

    // Deterministic sort by (timestampMs, ledgerSequence, operationIndex, originalIndex)
    parsed.sort(
      (a, b) =>
        a.timestampMs - b.timestampMs ||
        a.ledgerSequence - b.ledgerSequence ||
        a.operationIndex - b.operationIndex ||
        a.originalIndex - b.originalIndex,
    );

    const lotsByAsset = new Map<string, InventoryLot[]>();
    const summaries = new Map<string, MutableAssetSummary>();

    const getSummary = (asset: string): MutableAssetSummary => {
      let s = summaries.get(asset);
      if (!s) {
        s = {
          acquiredStroops: 0n,
          disposedStroops: 0n,
          feeStroops: 0n,
          realizedCostBasisStroops: 0n,
          realizedProceedsStroops: 0n,
        };
        summaries.set(asset, s);
      }
      return s;
    };

    const addLot = (
      asset: string,
      lotId: string,
      tx: ParsedTx,
      qtyStroops: bigint,
      costBasisStroops: bigint,
    ): void => {
      let lots = lotsByAsset.get(asset);
      if (!lots) {
        lots = [];
        lotsByAsset.set(asset, lots);
      }
      lots.push({
        lotId,
        acquiredAt: tx.timestampMs,
        ledgerSequence: tx.ledgerSequence,
        operationIndex: tx.operationIndex,
        originalStroops: qtyStroops,
        remainingStroops: qtyStroops,
        totalCostBasisStroops: costBasisStroops,
      });
      getSummary(asset).acquiredStroops += qtyStroops;
    };

    const consumeLots = (
      asset: string,
      qtyStroops: bigint,
      tx: ParsedTx,
      isFeeDeduction: boolean,
    ): { realizedCost: bigint; shortfall: bigint } => {
      const lots = lotsByAsset.get(asset) ?? [];
      const summary = getSummary(asset);
      if (!isFeeDeduction) {
        summary.disposedStroops += qtyStroops;
      }

      let candidates: InventoryLot[];
      if (method === 'FIFO') {
        candidates = lots.filter((l) => l.remainingStroops > 0n);
      } else if (method === 'LIFO') {
        candidates = lots.filter((l) => l.remainingStroops > 0n).reverse();
      } else if (method === 'HIFO') {
        candidates = lots
          .filter((l) => l.remainingStroops > 0n)
          .sort((a, b) => {
            // Exact cross-multiplication: higher unit cost first
            const lhs = b.totalCostBasisStroops * a.originalStroops;
            const rhs = a.totalCostBasisStroops * b.originalStroops;
            if (lhs !== rhs) return lhs > rhs ? 1 : -1;
            return (
              a.acquiredAt - b.acquiredAt ||
              a.ledgerSequence - b.ledgerSequence ||
              a.operationIndex - b.operationIndex
            );
          });
      } else {
        // SPEC_ID
        candidates = lots.filter((l) => l.remainingStroops > 0n && l.lotId === tx.lotId);
      }

      let remainingToConsume = qtyStroops;
      let realizedCost = 0n;

      for (const lot of candidates) {
        if (remainingToConsume === 0n) break;
        const take =
          lot.remainingStroops >= remainingToConsume ? remainingToConsume : lot.remainingStroops;
        const lotCost = (lot.totalCostBasisStroops * take) / lot.originalStroops;
        lot.remainingStroops -= take;
        remainingToConsume -= take;
        realizedCost += lotCost;
      }

      if (remainingToConsume > 0n) {
        unmatchedDisposals.push({
          index: tx.originalIndex,
          timestamp: tx.timestamp,
          asset,
          shortfallStroops: remainingToConsume.toString(),
        });
        add(
          'negative-inventory',
          `transactions[${tx.originalIndex}]`,
          `Negative inventory anomaly for "${asset}": disposal exceeds available balance by ${formatStroops(remainingToConsume)} (${remainingToConsume.toString()} stroops)`,
          'critical',
        );
      }

      return { realizedCost, shortfall: remainingToConsume };
    };

    for (const tx of parsed) {
      // Record fee attribution
      if (tx.feeAmountStroops > 0n) {
        getSummary(tx.feeAsset).feeStroops += tx.feeAmountStroops;
      }

      if (tx.type === 'acquisition') {
        const lotId = tx.lotId ?? `lot-${tx.originalIndex}`;
        addLot(tx.asset, lotId, tx, tx.quantityStroops, tx.costBasisStroops);
        if (tx.feeAmountStroops > 0n && (this.deductAllFees || tx.feeAsset === tx.asset)) {
          consumeLots(tx.feeAsset, tx.feeAmountStroops, tx, true);
        }
      } else if (tx.type === 'disposal') {
        const { realizedCost } = consumeLots(tx.asset, tx.quantityStroops, tx, false);
        const summary = getSummary(tx.asset);
        summary.realizedCostBasisStroops += realizedCost;
        summary.realizedProceedsStroops += tx.proceedsStroops;
        if (tx.feeAmountStroops > 0n && (this.deductAllFees || tx.feeAsset === tx.asset)) {
          consumeLots(tx.feeAsset, tx.feeAmountStroops, tx, true);
        }
      } else if (tx.type === 'trade') {
        // Dispose `tx.asset`, acquire `tx.acquiredAsset`
        const { realizedCost } = consumeLots(tx.asset, tx.quantityStroops, tx, false);
        const disposedSummary = getSummary(tx.asset);
        disposedSummary.realizedCostBasisStroops += realizedCost;
        disposedSummary.realizedProceedsStroops += tx.proceedsStroops;

        const acquiredLotCost = tx.costBasisStroops > 0n ? tx.costBasisStroops : tx.proceedsStroops;
        addLot(
          tx.acquiredAsset!,
          `trade-lot-${tx.originalIndex}`,
          tx,
          tx.acquiredQuantityStroops!,
          acquiredLotCost,
        );
        if (tx.feeAmountStroops > 0n && (this.deductAllFees || tx.feeAsset === tx.asset)) {
          consumeLots(tx.feeAsset, tx.feeAmountStroops, tx, true);
        }
      } else if (tx.type === 'fee') {
        consumeLots(tx.asset, tx.quantityStroops, tx, true);
      }
    }

    const assetSummaries: Record<string, AssetReconciliationSummary> = {};
    for (const [asset, s] of [...summaries.entries()].sort(([a], [b]) => a.localeCompare(b))) {
      const openLots = lotsByAsset.get(asset) ?? [];
      const endingBalance = openLots.reduce((acc, l) => acc + l.remainingStroops, 0n);
      const gainLoss = s.realizedProceedsStroops - s.realizedCostBasisStroops;
      assetSummaries[asset] = {
        acquiredStroops: s.acquiredStroops.toString(),
        disposedStroops: s.disposedStroops.toString(),
        feeStroops: s.feeStroops.toString(),
        endingBalanceStroops: endingBalance.toString(),
        realizedCostBasis: formatStroops(s.realizedCostBasisStroops),
        realizedProceeds: formatStroops(s.realizedProceedsStroops),
        realizedGainLoss: formatStroops(gainLoss),
      };
    }

    const ok = findings.every((f) => f.severity !== 'error' && f.severity !== 'critical');
    return {
      ok,
      method,
      transactionCount: rawItems.length,
      assetSummaries,
      unmatchedDisposals,
      findings,
    };
  }
}

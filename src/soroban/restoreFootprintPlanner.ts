/**
 * Soroban state-archival `RestoreFootprintOp` cost simulator and
 * batch-restoration planner.
 *
 * When persistent entries expire they enter the state archive and must be
 * restored before use. This planner orders archived `LedgerKey`s so contract
 * WASM code and instances restore before dependent persistent data, packs them
 * into batches that respect ledger-entry and write-byte ceilings, and estimates
 * the minimum resource fee per batch.
 */
import { xdr } from '@stellar/stellar-base';
import type { Diagnostic } from '../types.js';

export const RESTORE_BATCH_LIMIT_RULE = 'soroban/restore-batch-limit';

export type ArchivedKeyKind = 'contract-code' | 'contract-instance' | 'contract-data' | 'other';

export interface ArchivedKey {
  /** Base64 LedgerKey XDR. */
  keyXdr: string;
  byteSize?: number;
  contractId?: string;
  kind?: ArchivedKeyKind;
}

export interface RestoreLimitConfig {
  maxEntriesPerBatch?: number;
  maxWriteBytesPerBatch?: number;
  writeLedgerEntryFeeStroops?: string | number | bigint;
  rentPerByteStroops?: string | number | bigint;
  baseFeeStroops?: string | number | bigint;
}

export interface RestoreBatch {
  index: number;
  entries: ArchivedKey[];
  entryCount: number;
  writeBytes: number;
  feeStroops: bigint;
  withinLimits: boolean;
}

export interface RestorePlan {
  batches: RestoreBatch[];
  totalEntries: number;
  totalWriteBytes: number;
  totalFeeStroops: bigint;
  limits: {
    maxEntriesPerBatch: number;
    maxWriteBytesPerBatch: number;
  };
  diagnostics: Diagnostic[];
  withinLimits: boolean;
}

const DEFAULT_MAX_ENTRIES = 200;
const DEFAULT_MAX_WRITE_BYTES = 100_000;
const DEFAULT_WRITE_ENTRY_FEE = 1000n;
const DEFAULT_RENT_PER_BYTE = 1n;
const DEFAULT_BASE_FEE = 100n;
const KEY_KIND_PRIORITY: Record<ArchivedKeyKind, number> = {
  'contract-code': 0,
  'contract-instance': 1,
  'contract-data': 2,
  other: 3,
};

function toBigInt(value: string | number | bigint | undefined, fallback: bigint): bigint {
  if (value === undefined) return fallback;
  if (typeof value === 'bigint') return value;
  if (typeof value === 'number') return BigInt(Math.trunc(value));
  try {
    return BigInt(value);
  } catch {
    return fallback;
  }
}

/** Best-effort inspection of a LedgerKey XDR string. */
export function inspectLedgerKey(keyXdr: string): ArchivedKeyKind {
  try {
    const key = xdr.LedgerKey.fromXDR(keyXdr, 'base64');
    switch (key.switch().name) {
      case 'contractCode':
        return 'contract-code';
      case 'contractData':
        if (key.contractData().key().switch().name === 'scvLedgerKeyContractInstance') {
          return 'contract-instance';
        }
        return 'contract-data';
      default:
        return 'other';
    }
  } catch {
    return 'other';
  }
}

/** Default byte size estimate for an entry when the input omits it. */
function byteSizeOf(entry: ArchivedKey): number {
  if (entry.byteSize !== undefined && entry.byteSize > 0) return entry.byteSize;
  try {
    return Buffer.from(entry.keyXdr, 'base64').length;
  } catch {
    return entry.keyXdr.length;
  }
}

export class RestoreFootprintPlanner {
  private readonly config: RestoreLimitConfig;

  constructor(config: RestoreLimitConfig = {}) {
    this.config = config;
  }

  /** Plans dependency-ordered restoration batches for archived keys. */
  plan(keys: readonly ArchivedKey[]): RestorePlan {
    const maxEntries = this.config.maxEntriesPerBatch ?? DEFAULT_MAX_ENTRIES;
    const maxWriteBytes = this.config.maxWriteBytesPerBatch ?? DEFAULT_MAX_WRITE_BYTES;
    const writeFee = toBigInt(this.config.writeLedgerEntryFeeStroops, DEFAULT_WRITE_ENTRY_FEE);
    const rentPerByte = toBigInt(this.config.rentPerByteStroops, DEFAULT_RENT_PER_BYTE);
    const baseFee = toBigInt(this.config.baseFeeStroops, DEFAULT_BASE_FEE);

    const enriched: (ArchivedKey & { _kind: ArchivedKeyKind; _size: number; _order: number })[] =
      keys.map((entry, index) => ({
        ...entry,
        _kind: entry.kind ?? inspectLedgerKey(entry.keyXdr),
        _size: byteSizeOf(entry),
        _order: index,
      }));

    // Dependency order: contract code, then contract instance, then persistent
    // data; stable by input order inside each group.
    enriched.sort((a, b) => {
      const byKind = KEY_KIND_PRIORITY[a._kind] - KEY_KIND_PRIORITY[b._kind];
      return byKind !== 0 ? byKind : a._order - b._order;
    });

    const batches: RestoreBatch[] = [];
    const diagnostics: Diagnostic[] = [];
    let current: typeof enriched = [];
    let currentBytes = 0;

    const flush = (): void => {
      if (current.length === 0) return;
      const index = batches.length;
      const excessBytes = currentBytes > maxWriteBytes;
      const excessEntries = current.length > maxEntries;
      const withinLimits = !excessBytes && !excessEntries;
      if (!withinLimits) {
        diagnostics.push({
          rule: RESTORE_BATCH_LIMIT_RULE,
          severity: 'error',
          category: 'network',
          message: `Restoration batch ${index} exceeds limits: ${current.length}/${maxEntries} entries, ${currentBytes}/${maxWriteBytes} bytes`,
          suggestion: 'Reduce entry sizes or lower the per-batch ceiling.',
        });
      }
      const feeStroops =
        baseFee + writeFee * BigInt(current.length) + rentPerByte * BigInt(currentBytes);
      batches.push({
        index,
        entries: current.map(({ _kind: _k, _size: _s, _order: _o, ...entry }) => entry),
        entryCount: current.length,
        writeBytes: currentBytes,
        feeStroops,
        withinLimits,
      });
      current = [];
      currentBytes = 0;
    };

    for (const entry of enriched) {
      const wouldExceedCount = current.length + 1 > maxEntries;
      const wouldExceedBytes = current.length > 0 && currentBytes + entry._size > maxWriteBytes;
      if (wouldExceedCount || wouldExceedBytes) flush();
      current.push(entry);
      currentBytes += entry._size;
    }
    flush();

    const totalWriteBytes = batches.reduce((sum, batch) => sum + batch.writeBytes, 0);
    const totalFeeStroops = batches.reduce((sum, batch) => sum + batch.feeStroops, 0n);

    return {
      batches,
      totalEntries: keys.length,
      totalWriteBytes,
      totalFeeStroops,
      limits: { maxEntriesPerBatch: maxEntries, maxWriteBytesPerBatch: maxWriteBytes },
      diagnostics,
      withinLimits: diagnostics.length === 0,
    };
  }

  /** Renders the plan as a Markdown document for review. */
  toMarkdown(plan: RestorePlan): string {
    const lines: string[] = [];
    lines.push('# RestoreFootprint restoration plan');
    lines.push('');
    lines.push(
      `Entries: ${plan.totalEntries} · Write bytes: ${plan.totalWriteBytes} · Batches: ${plan.batches.length} · Total fee: ${plan.totalFeeStroops} stroops`,
    );
    lines.push('');
    for (const batch of plan.batches) {
      lines.push(`## Batch ${batch.index + 1}`);
      lines.push('');
      lines.push(
        `Entries: ${batch.entryCount}/${plan.limits.maxEntriesPerBatch} · Write bytes: ${batch.writeBytes}/${plan.limits.maxWriteBytesPerBatch} · Fee: ${batch.feeStroops} stroops · Within limits: ${batch.withinLimits}`,
      );
      lines.push('');
      lines.push('| # | Kind | Contract | Bytes | Key XDR |');
      lines.push('|---|---|---|---|---|');
      batch.entries.forEach((entry, index) => {
        lines.push(
          `| ${index + 1} | ${entry.kind ?? inspectLedgerKey(entry.keyXdr)} | ${entry.contractId ?? ''} | ${byteSizeOf(entry)} | \`${entry.keyXdr.slice(0, 16)}…\` |`,
        );
      });
      lines.push('');
    }
    return lines.join('\n');
  }
}

export function planRestore(
  keys: readonly ArchivedKey[],
  config: RestoreLimitConfig = {},
): RestorePlan {
  return new RestoreFootprintPlanner(config).plan(keys);
}

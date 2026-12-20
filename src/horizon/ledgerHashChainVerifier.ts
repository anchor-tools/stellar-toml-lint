/**
 * LedgerHeaderHistoryEntry XDR hash-chain continuity verifier.
 *
 * Stellar history archives store one RFC 5531 record-marked
 * `LedgerHeaderHistoryEntry` per record. Each entry carries the SHA-256 hash of
 * its own header and the previous ledger's hash, which makes a continuous
 * stream of headers cryptographically verifiable without trusting the archive.
 */
import { createHash } from 'node:crypto';
import { createReadStream } from 'node:fs';
import { open } from 'node:fs/promises';
import { Readable } from 'node:stream';
import { createGunzip, gunzipSync } from 'node:zlib';
import { xdr } from '@stellar/stellar-base';

export type LedgerChainIssueKind =
  | 'malformed-record'
  | 'self-hash'
  | 'sequence-gap'
  | 'parent-hash'
  | 'timestamp-regression'
  | 'ledger-version-regression';

export interface LedgerChainIssue {
  kind: LedgerChainIssueKind;
  /** Ledger sequence number from the offending header, when it decoded. */
  ledgerSeq?: number;
  expected?: string | number;
  actual?: string | number;
  message: string;
}

export interface LedgerChainReport {
  ok: boolean;
  entriesChecked: number;
  firstLedgerSeq?: number;
  lastLedgerSeq?: number;
  issues: LedgerChainIssue[];
}

export interface LedgerChainVerifyOptions {
  /** Force gzip handling. By default gzip is detected from magic bytes. */
  gzip?: boolean;
}

export type LedgerChainInput = Buffer | Uint8Array | AsyncIterable<Uint8Array>;

export class RecordMarkingError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'RecordMarkingError';
  }
}

interface VerificationState {
  report: LedgerChainReport;
  previousHash?: Buffer;
  previousLedgerSeq?: number;
  previousCloseTime?: bigint;
  previousLedgerVersion?: number;
}

/**
 * Verifies the self-hash, parent hash, ledger numbering, close time, and
 * protocol version continuity of a record-marked ledger header stream.
 */
export class LedgerHashChainVerifier {
  async verifyBuffer(
    input: Uint8Array,
    options: LedgerChainVerifyOptions = {},
  ): Promise<LedgerChainReport> {
    return this.verify(input, options);
  }

  async verify(
    input: LedgerChainInput,
    options: LedgerChainVerifyOptions = {},
  ): Promise<LedgerChainReport> {
    const report: LedgerChainReport = { ok: true, entriesChecked: 0, issues: [] };
    const state: VerificationState = { report };
    const stream = toRecordStream(input, options);

    let recordIndex = 0;
    try {
      for await (const record of parseRecordMarked(stream)) {
        recordIndex++;
        let entry: xdr.LedgerHeaderHistoryEntry;
        try {
          entry = xdr.LedgerHeaderHistoryEntry.fromXDR(record);
        } catch (error) {
          report.issues.push({
            kind: 'malformed-record',
            message: `Record ${recordIndex} is not a valid LedgerHeaderHistoryEntry: ${errorMessage(
              error,
            )}`,
          });
          continue;
        }
        verifyEntry(entry, state);
      }
    } catch (error) {
      if (error instanceof RecordMarkingError) {
        report.issues.push({ kind: 'malformed-record', message: error.message });
      } else {
        throw error;
      }
    }

    report.ok = report.issues.length === 0;
    return report;
  }

  async verifyFile(
    path: string,
    options: LedgerChainVerifyOptions = {},
  ): Promise<LedgerChainReport> {
    const gzip = options.gzip ?? (await fileStartsWithGzipMagic(path));
    const file = createReadStream(path);
    const stream = gzip ? file.pipe(createGunzip()) : file;
    return this.verify(stream, { ...options, gzip: false });
  }
}

function verifyEntry(entry: xdr.LedgerHeaderHistoryEntry, state: VerificationState): void {
  const { report } = state;
  const header = entry.header();
  const ledgerSeq = header.ledgerSeq();
  const headerHash = sha256(header.toXDR());
  const entryHash = entry.hash();
  const previousLedgerHash = header.previousLedgerHash();
  const closeTime = BigInt(header.scpValue().closeTime().toString());
  const ledgerVersion = header.ledgerVersion();

  report.entriesChecked++;
  report.firstLedgerSeq ??= ledgerSeq;
  report.lastLedgerSeq = ledgerSeq;

  if (!entryHash.equals(headerHash)) {
    report.issues.push({
      kind: 'self-hash',
      ledgerSeq,
      expected: headerHash.toString('hex'),
      actual: entryHash.toString('hex'),
      message: `Ledger ${ledgerSeq} entry hash does not match SHA256(header XDR)`,
    });
  }

  if (state.previousLedgerSeq !== undefined) {
    const expectedSeq = state.previousLedgerSeq + 1;
    if (ledgerSeq !== expectedSeq) {
      report.issues.push({
        kind: 'sequence-gap',
        ledgerSeq,
        expected: expectedSeq,
        actual: ledgerSeq,
        message: `Ledger sequence gap: expected ${expectedSeq}, found ${ledgerSeq}`,
      });
    }
  }

  if (state.previousHash !== undefined && !previousLedgerHash.equals(state.previousHash)) {
    report.issues.push({
      kind: 'parent-hash',
      ledgerSeq,
      expected: state.previousHash.toString('hex'),
      actual: previousLedgerHash.toString('hex'),
      message: `Ledger ${ledgerSeq} previousLedgerHash does not match the previous entry hash`,
    });
  }

  if (state.previousCloseTime !== undefined && closeTime < state.previousCloseTime) {
    report.issues.push({
      kind: 'timestamp-regression',
      ledgerSeq,
      expected: state.previousCloseTime.toString(),
      actual: closeTime.toString(),
      message: `Ledger ${ledgerSeq} closeTime regressed from ${state.previousCloseTime} to ${closeTime}`,
    });
  }

  if (state.previousLedgerVersion !== undefined && ledgerVersion < state.previousLedgerVersion) {
    report.issues.push({
      kind: 'ledger-version-regression',
      ledgerSeq,
      expected: state.previousLedgerVersion,
      actual: ledgerVersion,
      message: `Ledger ${ledgerSeq} ledgerVersion regressed from ${state.previousLedgerVersion} to ${ledgerVersion}`,
    });
  }

  state.previousHash = Buffer.from(entryHash);
  state.previousLedgerSeq = ledgerSeq;
  state.previousCloseTime = closeTime;
  state.previousLedgerVersion = ledgerVersion;
}

function sha256(data: Buffer): Buffer {
  return createHash('sha256').update(data).digest();
}

/**
 * Parses RFC 5531 record-marking fragments. The high bit of each 4-byte
 * fragment header marks the last fragment of a record; lower 31 bits are the
 * fragment byte length.
 */
async function* parseRecordMarked(stream: AsyncIterable<Uint8Array>): AsyncGenerator<Buffer> {
  let pending: Buffer = Buffer.alloc(0);
  let fragments: Buffer[] = [];

  for await (const raw of stream) {
    const chunk = Buffer.isBuffer(raw) ? raw : Buffer.from(raw);
    if (chunk.length === 0) continue;
    pending = pending.length === 0 ? chunk : Buffer.concat([pending, chunk]);

    let offset = 0;
    while (pending.length - offset >= 4) {
      const header = pending.readUInt32BE(offset);
      const isLast = (header & 0x80000000) !== 0;
      const length = header & 0x7fffffff;
      const end = offset + 4 + length;
      if (pending.length < end) break;

      fragments.push(Buffer.from(pending.subarray(offset + 4, end)));
      offset = end;

      if (isLast) {
        const record =
          fragments.length === 1 && fragments[0] ? fragments[0] : Buffer.concat(fragments);
        fragments = [];
        yield record;
      }
    }

    pending = offset >= pending.length ? Buffer.alloc(0) : Buffer.from(pending.subarray(offset));
  }

  if (pending.length > 0 || fragments.length > 0) {
    throw new RecordMarkingError('Truncated RFC 5531 record-marked stream');
  }
}

function toRecordStream(
  input: LedgerChainInput,
  options: LedgerChainVerifyOptions,
): AsyncIterable<Uint8Array> {
  if (hasAsyncIterator(input)) {
    return options.gzip ? gunzipIterable(input) : input;
  }

  const buffer = Buffer.isBuffer(input) ? input : Buffer.from(input);
  const gzip = options.gzip ?? isGzip(buffer);
  return singleChunk(gzip ? gunzipSync(buffer) : buffer);
}

function isAsyncIterable(value: unknown): value is AsyncIterable<Uint8Array> {
  return (
    typeof value === 'object' &&
    value !== null &&
    typeof (value as { [Symbol.asyncIterator]?: unknown })[Symbol.asyncIterator] === 'function'
  );
}

// Kept separate from the assertion above so the public entry point stays
// readable: TypeScript narrows through this helper on the union input.
function hasAsyncIterator(input: LedgerChainInput): input is AsyncIterable<Uint8Array> {
  return isAsyncIterable(input);
}

async function* singleChunk(data: Buffer): AsyncGenerator<Buffer> {
  yield data;
}

async function* gunzipIterable(source: AsyncIterable<Uint8Array>): AsyncGenerator<Buffer> {
  const gunzip = createGunzip();
  Readable.from(source).pipe(gunzip);
  for await (const chunk of gunzip) {
    yield Buffer.from(chunk);
  }
}

function isGzip(data: Uint8Array): boolean {
  return data.length >= 2 && data[0] === 0x1f && data[1] === 0x8b;
}

async function fileStartsWithGzipMagic(path: string): Promise<boolean> {
  const handle = await open(path, 'r');
  try {
    const header = Buffer.alloc(2);
    const { bytesRead } = await handle.read(header, 0, 2, 0);
    return bytesRead === 2 && isGzip(header);
  } finally {
    await handle.close();
  }
}

function errorMessage(error: unknown): string {
  return String(error);
}

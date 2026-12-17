import { describe, expect, it } from 'vitest';
import { createHash } from 'node:crypto';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { gzipSync } from 'node:zlib';
import { xdr } from '@stellar/stellar-base';
import {
  LedgerHashChainVerifier,
  RecordMarkingError,
} from '../src/horizon/ledgerHashChainVerifier.js';

interface LedgerSpec {
  seq: number;
  previousLedgerHash: Buffer;
  closeTime?: bigint;
  ledgerVersion?: number;
  entryHashOverride?: Buffer;
}

function makeEntry(spec: LedgerSpec): {
  entry: xdr.LedgerHeaderHistoryEntry;
  headerHash: Buffer;
} {
  const header = new xdr.LedgerHeader({
    ledgerVersion: spec.ledgerVersion ?? 22,
    previousLedgerHash: spec.previousLedgerHash,
    scpValue: new xdr.StellarValue({
      txSetHash: Buffer.alloc(32, spec.seq & 0xff),
      closeTime: xdr.Uint64.fromString(String(spec.closeTime ?? BigInt(1000 + spec.seq))),
      upgrades: [],
      ext: xdr.StellarValueExt.stellarValueBasic(),
    }),
    txSetResultHash: Buffer.alloc(32, (spec.seq + 1) & 0xff),
    bucketListHash: Buffer.alloc(32, (spec.seq + 2) & 0xff),
    ledgerSeq: spec.seq,
    totalCoins: xdr.Int64.fromString('100000000000000000'),
    feePool: xdr.Int64.fromString('0'),
    inflationSeq: 0,
    idPool: xdr.Uint64.fromString('0'),
    baseFee: 100,
    baseReserve: 100,
    maxTxSetSize: 100,
    skipList: [Buffer.alloc(32, 1), Buffer.alloc(32, 2), Buffer.alloc(32, 3), Buffer.alloc(32, 4)],
    ext: new xdr.LedgerHeaderExt(0),
  });
  const headerHash = createHash('sha256').update(header.toXDR()).digest();
  const entry = new xdr.LedgerHeaderHistoryEntry({
    hash: spec.entryHashOverride ?? headerHash,
    header,
    ext: new xdr.LedgerHeaderHistoryEntryExt(0),
  });
  return { entry, headerHash };
}

function markRecord(record: Buffer, fragmentSize?: number): Buffer {
  if (!fragmentSize || fragmentSize >= record.length) {
    const header = Buffer.alloc(4);
    header.writeUInt32BE((0x80000000 | record.length) >>> 0, 0);
    return Buffer.concat([header, record]);
  }
  const chunks: Buffer[] = [];
  for (let offset = 0; offset < record.length; offset += fragmentSize) {
    const fragment = record.subarray(offset, offset + fragmentSize);
    const isLast = offset + fragmentSize >= record.length;
    const header = Buffer.alloc(4);
    header.writeUInt32BE(((isLast ? 0x80000000 : 0) | fragment.length) >>> 0, 0);
    chunks.push(header, fragment);
  }
  return Buffer.concat(chunks);
}

function makeChain(count = 10): {
  entries: xdr.LedgerHeaderHistoryEntry[];
  stream: Buffer;
} {
  const entries: xdr.LedgerHeaderHistoryEntry[] = [];
  let previousHash = Buffer.alloc(32, 0);
  for (let seq = 1; seq <= count; seq++) {
    const { entry } = makeEntry({
      seq,
      previousLedgerHash: previousHash,
      closeTime: BigInt(1000 + seq),
      ledgerVersion: 22,
    });
    entries.push(entry);
    previousHash = Buffer.from(entry.hash());
  }
  const stream = Buffer.concat(entries.map((entry) => markRecord(entry.toXDR())));
  return { entries, stream };
}

describe('LedgerHashChainVerifier', () => {
  it('verifies a valid synthetic 10-ledger record-marked stream', async () => {
    const { stream } = makeChain(10);
    const report = await new LedgerHashChainVerifier().verifyBuffer(stream);
    expect(report).toEqual({
      ok: true,
      entriesChecked: 10,
      firstLedgerSeq: 1,
      lastLedgerSeq: 10,
      issues: [],
    });
  });

  it('handles fragmented records with high-bit last-fragment markers', async () => {
    const { entries } = makeChain(3);
    const stream = Buffer.concat(entries.map((entry) => markRecord(entry.toXDR(), 128)));
    const report = await new LedgerHashChainVerifier().verify(stream);
    expect(report.ok).toBe(true);
    expect(report.entriesChecked).toBe(3);
  });

  it('handles chunked async streams including empty chunks and gzip', async () => {
    const { entries } = makeChain(3);
    const raw = Buffer.concat(entries.map((entry) => markRecord(entry.toXDR(), 100)));
    async function* chunked(data: Uint8Array): AsyncGenerator<Uint8Array> {
      yield new Uint8Array();
      for (let offset = 0; offset < data.length; offset += 17) {
        yield data.subarray(offset, offset + 17);
      }
    }
    const plain = await new LedgerHashChainVerifier().verify(chunked(raw));
    expect(plain.ok).toBe(true);

    const compressed = gzipSync(raw);
    const gzipped = await new LedgerHashChainVerifier().verify(chunked(compressed), {
      gzip: true,
    });
    expect(gzipped.ok).toBe(true);

    const detected = await new LedgerHashChainVerifier().verify(compressed);
    expect(detected.ok).toBe(true);
  });

  it('detects a corrupted self hash and reports the ledger sequence', async () => {
    const { entries } = makeChain(2);
    const bad = makeEntry({
      seq: 3,
      previousLedgerHash: entries[1]!.hash(),
      entryHashOverride: Buffer.alloc(32, 0xaa),
    });
    const stream = Buffer.concat([...entries, bad.entry].map((e) => markRecord(e.toXDR())));
    const report = await new LedgerHashChainVerifier().verifyBuffer(stream);
    expect(report.ok).toBe(false);
    expect(report.issues.some((issue) => issue.kind === 'self-hash' && issue.ledgerSeq === 3)).toBe(
      true,
    );
  });

  it('detects a parent hash break', async () => {
    const first = makeEntry({ seq: 10, previousLedgerHash: Buffer.alloc(32) }).entry;
    const second = makeEntry({
      seq: 11,
      previousLedgerHash: Buffer.alloc(32, 0xff),
    }).entry;
    const stream = Buffer.concat([first, second].map((e) => markRecord(e.toXDR())));
    const report = await new LedgerHashChainVerifier().verifyBuffer(stream);
    expect(report.issues).toHaveLength(1);
    expect(report.issues[0]).toMatchObject({ kind: 'parent-hash', ledgerSeq: 11 });
  });

  it('detects a skipped ledger sequence', async () => {
    const first = makeEntry({ seq: 20, previousLedgerHash: Buffer.alloc(32) }).entry;
    const third = makeEntry({ seq: 22, previousLedgerHash: first.hash() }).entry;
    const stream = Buffer.concat([first, third].map((e) => markRecord(e.toXDR())));
    const report = await new LedgerHashChainVerifier().verifyBuffer(stream);
    expect(report.issues).toHaveLength(1);
    expect(report.issues[0]).toMatchObject({
      kind: 'sequence-gap',
      ledgerSeq: 22,
      expected: 21,
      actual: 22,
    });
  });

  it('detects timestamp and ledger-version regression', async () => {
    const first = makeEntry({
      seq: 1,
      previousLedgerHash: Buffer.alloc(32),
      closeTime: 500n,
      ledgerVersion: 23,
    }).entry;
    const second = makeEntry({
      seq: 2,
      previousLedgerHash: first.hash(),
      closeTime: 400n,
      ledgerVersion: 21,
    }).entry;
    const stream = Buffer.concat([first, second].map((e) => markRecord(e.toXDR())));
    const report = await new LedgerHashChainVerifier().verifyBuffer(stream);
    const kinds = report.issues.map((issue) => issue.kind);
    expect(kinds).toContain('timestamp-regression');
    expect(kinds).toContain('ledger-version-regression');
    expect(report.issues.every((issue) => issue.ledgerSeq === 2)).toBe(true);
  });

  it('reports malformed XDR records and continues with later valid entries', async () => {
    const { entries } = makeChain(2);
    const badRecord = markRecord(Buffer.from([1, 2, 3, 4]));
    const stream = Buffer.concat([badRecord, ...entries.map((entry) => markRecord(entry.toXDR()))]);
    const report = await new LedgerHashChainVerifier().verifyBuffer(stream);
    expect(report.entriesChecked).toBe(2);
    expect(report.issues[0]).toMatchObject({ kind: 'malformed-record' });
  });

  it('reports a truncated RFC 5531 stream', async () => {
    const truncated = Buffer.from([0x00, 0x00, 0x00, 0x10, 0x01, 0x02]);
    const report = await new LedgerHashChainVerifier().verifyBuffer(truncated);
    expect(report.ok).toBe(false);
    expect(report.issues[0]?.kind).toBe('malformed-record');
    expect(RecordMarkingError).toBeDefined();
  });

  it('verifies gzip and plain files', async () => {
    const dir = await mkdtemp(join(tmpdir(), 'ledger-chain-test-'));
    try {
      const { stream } = makeChain(2);
      const plainPath = join(dir, 'ledger.xdr');
      const gzPath = join(dir, 'ledger.xdr.gz');
      await writeFile(plainPath, stream);
      await writeFile(gzPath, gzipSync(stream));
      const verifier = new LedgerHashChainVerifier();

      const plain = await verifier.verifyFile(plainPath);
      expect(plain.ok).toBe(true);
      expect(plain.entriesChecked).toBe(2);

      const gz = await verifier.verifyFile(gzPath);
      expect(gz.ok).toBe(true);
      expect(gz.entriesChecked).toBe(2);

      const forced = await verifier.verifyFile(gzPath, { gzip: true });
      expect(forced.ok).toBe(true);
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });

  it('reports an empty stream as ok with zero entries', async () => {
    const report = await new LedgerHashChainVerifier().verifyBuffer(Buffer.alloc(0));
    expect(report).toEqual({ ok: true, entriesChecked: 0, issues: [] });
  });

  it('accepts plain Uint8Array input and rethrows non-framing stream errors', async () => {
    const { stream } = makeChain(1);
    const report = await new LedgerHashChainVerifier().verifyBuffer(new Uint8Array(stream));
    expect(report.ok).toBe(true);

    async function* failingStream(): AsyncGenerator<Uint8Array> {
      yield stream;
      throw new Error('disk read failed');
    }
    await expect(new LedgerHashChainVerifier().verify(failingStream())).rejects.toThrow(
      'disk read failed',
    );
  });
});

import { describe, expect, it } from 'vitest';
import {
  Account,
  Asset,
  Keypair,
  MuxedAccount,
  Networks,
  Operation,
  TransactionBuilder,
} from '@stellar/stellar-base';
import {
  BumpSequenceAnalyzer,
  DEFAULT_WARN_HEADROOM,
  INT64_MAX,
  analyzeBumpSequence,
  classifyEnvelope,
  parseEnvelopeFile,
  parseSequence,
  renderBumpReport,
  resolveNetworkPassphrase,
  type EnvelopeInput,
} from '../../src/classic/bumpSequenceAnalyzer.js';

const kp = (n: number) => Keypair.fromRawEd25519Seed(Buffer.alloc(32, n));
const ACCOUNT = kp(1).publicKey();
const OTHER = kp(2).publicKey();
const PASS = Networks.TESTNET;

interface EnvelopeOptions {
  source?: string;
  minAccountSequence?: string;
  minAccountSequenceAge?: number;
  minAccountSequenceLedgerGap?: number;
}

/** A signed-shape envelope whose sequence number is exactly `sequence`. */
function envelope(sequence: bigint, options: EnvelopeOptions = {}): string {
  const source = options.source ?? ACCOUNT;
  const transaction = new TransactionBuilder(new Account(source, (sequence - 1n).toString()), {
    fee: '100',
    networkPassphrase: PASS,
    ...(options.minAccountSequence !== undefined
      ? { minAccountSequence: options.minAccountSequence }
      : {}),
    ...(options.minAccountSequenceAge !== undefined
      ? { minAccountSequenceAge: options.minAccountSequenceAge }
      : {}),
    ...(options.minAccountSequenceLedgerGap !== undefined
      ? { minAccountSequenceLedgerGap: options.minAccountSequenceLedgerGap }
      : {}),
  })
    .addOperation(Operation.payment({ destination: OTHER, asset: Asset.native(), amount: '1' }))
    .setTimeout(0)
    .build();
  return transaction.toXDR();
}

const input = (id: string, xdr: string): EnvelopeInput => ({ id, xdr });
const analyze = (
  current: bigint | string,
  bumpTo: bigint | string,
  envelopes: EnvelopeInput[] = [],
) => analyzeBumpSequence({ currentSeq: current, bumpTo, envelopes, networkPassphrase: PASS });

describe('the operation itself', () => {
  it('calls a bump above the next sequence a forward bump', () => {
    const report = analyze(100n, 200n);
    expect(report.effect).toBe('forward');
    expect(report.sequenceAfter).toBe('200');
    expect(report.findings).toEqual([]);
    expect(report.ok).toBe(true);
  });

  it('flags a backward bump as an error', () => {
    const report = analyze(100n, 50n);
    expect(report.effect).toBe('backward');
    expect(report.ok).toBe(false);
    expect(report.findings.map((f) => f.id)).toEqual(['backward-bump']);
    // The carrying transaction still consumed current + 1.
    expect(report.sequenceAfter).toBe('101');
  });

  it('flags a bump equal to the current sequence as a no-op', () => {
    const report = analyze(100n, 100n);
    expect(report.effect).toBe('no-op');
    expect(report.findings[0]?.id).toBe('no-op-bump');
    expect(report.findings[0]?.message).toMatch(/equals the current sequence/);
  });

  it('flags a bump equal to the carrying transaction sequence as a no-op', () => {
    const report = analyze(100n, 101n);
    expect(report.effect).toBe('no-op');
    expect(report.findings[0]?.message).toMatch(/carries the operation/);
    expect(report.ok).toBe(false);
    expect(analyze(100n, 102n).effect).toBe('forward');
  });
});

describe('64-bit sequence numbers', () => {
  it('keeps full precision above 2^53', () => {
    const current = 9007199254740993n; // 2^53 + 1, not representable as a number
    const report = analyze(current.toString(), (current + 5n).toString());
    expect(report.currentSeq).toBe('9007199254740993');
    expect(report.bumpTo).toBe('9007199254740998');
    expect(report.sequenceAfter).toBe('9007199254740998');
    expect(Number(current + 5n)).not.toBe(Number(current + 4n) + 1); // the trap this avoids
  });

  it('parses decimal strings and rejects everything else', () => {
    expect(parseSequence('x', '0')).toBe(0n);
    expect(parseSequence('x', INT64_MAX.toString())).toBe(INT64_MAX);
    expect(parseSequence('x', 5n)).toBe(5n);
    for (const bad of ['-1', '1.5', '1e3', '0x10', ' 1', '', 'abc']) {
      expect(() => parseSequence('bumpTo', bad)).toThrow(/plain decimal integer/);
    }
    expect(() => parseSequence('bumpTo', (INT64_MAX + 1n).toString())).toThrow(/larger than/);
    expect(() => parseSequence('bumpTo', -1n)).toThrow(/between 0 and/);
    expect(() => parseSequence('bumpTo', INT64_MAX + 1n)).toThrow(/between 0 and/);
  });

  it('refuses an out-of-range input rather than clamping it', () => {
    expect(() => analyze('1', (INT64_MAX + 1n).toString())).toThrow(/larger than/);
    expect(() => analyze('-3', '5')).toThrow(/current sequence/);
  });
});

describe('INT64_MAX exhaustion', () => {
  it('rejects a bump to INT64_MAX as bricking the account', () => {
    const report = analyze(100n, INT64_MAX);
    expect(report.ok).toBe(false);
    expect(report.headroom).toBe('0');
    const finding = report.findings.find((f) => f.id === 'int64-exhausted');
    expect(finding?.severity).toBe('error');
    expect(finding?.message).toMatch(/could never submit another transaction/);
  });

  it('warns when the bump leaves little room', () => {
    const report = analyze(100n, INT64_MAX - 1000n);
    expect(report.ok).toBe(true);
    const finding = report.findings.find((f) => f.id === 'int64-near-exhaustion');
    expect(finding?.severity).toBe('warning');
    expect(finding?.message).toContain('1000 sequence numbers');
  });

  it('is quiet at exactly the warning distance and above', () => {
    expect(analyze(100n, INT64_MAX - DEFAULT_WARN_HEADROOM).findings).toEqual([]);
    expect(
      analyzeBumpSequence({
        currentSeq: 1n,
        bumpTo: INT64_MAX - 10n,
        warnHeadroom: 10n,
        networkPassphrase: PASS,
      }).findings,
    ).toEqual([]);
  });
});

describe('classifying one envelope', () => {
  it('splits at the account sequence after the bump', () => {
    expect(classifyEnvelope({ sequence: 199n }, 200n).classification).toBe('invalidated');
    const exact = classifyEnvelope({ sequence: 200n }, 200n);
    expect(exact.classification).toBe('exact-boundary');
    expect(exact.applicableNow).toBe(false);
    expect(exact.reason).toMatch(/invalidated, by exactly one/);
    const next = classifyEnvelope({ sequence: 201n }, 200n);
    expect(next.classification).toBe('preserved');
    expect(next.applicableNow).toBe(true);
    const later = classifyEnvelope({ sequence: 210n }, 200n);
    expect(later.classification).toBe('preserved');
    expect(later.applicableNow).toBe(false);
    expect(later.reason).toMatch(/9 above/);
  });

  it('lets a minSeqNum precondition bridge a gap', () => {
    const bridged = classifyEnvelope({ sequence: 210n, minSeqNum: 150n }, 200n);
    expect(bridged.classification).toBe('preserved');
    expect(bridged.applicableNow).toBe(true);
    expect(bridged.reason).toMatch(/minSeqNum/);
    const tooLow = classifyEnvelope({ sequence: 210n, minSeqNum: 205n }, 200n);
    expect(tooLow.applicableNow).toBe(false);
  });

  it('notes a minSeqAge or ledger-gap precondition it cannot evaluate', () => {
    expect(classifyEnvelope({ sequence: 201n, ageOrGap: true }, 200n).reason).toMatch(
      /minSeqAge or minSeqLedgerGap/,
    );
  });
});

describe('envelopes', () => {
  it('classifies a queue as invalidated, exact-boundary and preserved', () => {
    const report = analyze(100n, 200n, [
      input('late', envelope(205n)),
      input('exact', envelope(200n)),
      input('old', envelope(150n)),
      input('next', envelope(201n)),
    ]);
    expect(report.impacts.map((i) => [i.id, i.classification])).toEqual([
      ['old', 'invalidated'],
      ['exact', 'exact-boundary'],
      ['next', 'preserved'],
      ['late', 'preserved'],
    ]);
    expect(report.summary).toMatchObject({ invalidated: 1, exactBoundary: 1, preserved: 2 });
    expect(report.impacts[0]?.hash).toMatch(/^[0-9a-f]{64}$/);
    expect(report.impacts[0]?.account).toBe(ACCOUNT);
    expect(report.findings.map((f) => f.id)).toEqual(['exact-boundary']);
    expect(report.ok).toBe(true);
  });

  it('warns when the whole preserved queue is stranded above a gap', () => {
    const report = analyze(100n, 200n, [input('a', envelope(250n)), input('b', envelope(260n))]);
    const finding = report.findings.find((f) => f.id === 'queue-gap');
    expect(finding?.message).toContain('49 above the first sequence valid after the bump (201)');
  });

  it('does not warn about a gap when the queue starts right after the bump', () => {
    const report = analyze(100n, 200n, [input('a', envelope(201n)), input('b', envelope(250n))]);
    expect(report.findings.find((f) => f.id === 'queue-gap')).toBeUndefined();
  });

  it('says so when a forward bump invalidates nothing in the queue', () => {
    const report = analyze(100n, 200n, [input('a', envelope(201n))]);
    expect(report.findings.map((f) => f.id)).toEqual(['nothing-invalidated']);
  });

  it('handles a minSeqNum envelope and reports its precondition', () => {
    const report = analyze(100n, 200n, [
      input('bridged', envelope(260n, { minAccountSequence: '150' })),
    ]);
    expect(report.impacts[0]).toMatchObject({
      classification: 'preserved',
      applicableNow: true,
      minSeqNum: '150',
    });
    expect(report.findings.find((f) => f.id === 'queue-gap')).toBeUndefined();
  });

  it('notes age and ledger-gap preconditions', () => {
    const report = analyze(100n, 200n, [
      input('aged', envelope(201n, { minAccountSequenceAge: 60 })),
      input('gap', envelope(202n, { minAccountSequenceLedgerGap: 5 })),
    ]);
    expect(report.impacts.every((i) => /minSeqAge or minSeqLedgerGap/.test(i.reason))).toBe(true);
  });

  it('classifies the inner transaction of a fee bump', () => {
    const inner = TransactionBuilder.fromXDR(envelope(150n), PASS);
    const bump = TransactionBuilder.buildFeeBumpTransaction(kp(5), '200', inner as never, PASS);
    const report = analyze(100n, 200n, [input('bumped', bump.toXDR())]);
    expect(report.impacts[0]).toMatchObject({ classification: 'invalidated', account: ACCOUNT });
  });

  it('reads a muxed source as its base account', () => {
    const muxed = new MuxedAccount(new Account(ACCOUNT, '149'), '7').accountId();
    const xdr = new TransactionBuilder(new MuxedAccount(new Account(ACCOUNT, '149'), '7'), {
      fee: '100',
      networkPassphrase: PASS,
    })
      .addOperation(Operation.payment({ destination: OTHER, asset: Asset.native(), amount: '1' }))
      .setTimeout(0)
      .build()
      .toXDR();
    expect(muxed.startsWith('M')).toBe(true);
    const report = analyze(100n, 200n, [input('muxed', xdr)]);
    expect(report.impacts[0]?.account).toBe(ACCOUNT);
  });

  it('leaves out envelopes from another account when one is named', () => {
    const report = analyzeBumpSequence({
      currentSeq: 100n,
      bumpTo: 200n,
      account: ACCOUNT,
      networkPassphrase: PASS,
      envelopes: [
        input('mine', envelope(150n)),
        input('theirs', envelope(150n, { source: OTHER })),
      ],
    });
    expect(report.impacts.map((i) => i.id)).toEqual(['mine']);
    expect(report.ignored).toEqual([
      { id: 'theirs', reason: `source account ${OTHER} is not ${ACCOUNT}` },
    ]);
    expect(report.summary.ignored).toBe(1);
  });

  it('refuses a mix of accounts when none is named', () => {
    expect(() =>
      analyze(100n, 200n, [
        input('mine', envelope(150n)),
        input('theirs', envelope(150n, { source: OTHER })),
      ]),
    ).toThrow(/2 different source accounts/);
  });

  it('rejects an invalid account', () => {
    expect(() => analyzeBumpSequence({ currentSeq: 1n, bumpTo: 5n, account: 'nope' })).toThrow(
      /not a valid G/,
    );
  });

  it('reports an unreadable envelope and carries on with the rest', () => {
    const report = analyze(100n, 200n, [input('junk', 'not-xdr'), input('ok', envelope(150n))]);
    expect(report.ok).toBe(false);
    expect(report.findings.find((f) => f.id === 'envelope-unreadable')?.message).toContain('junk');
    expect(report.ignored.map((i) => i.id)).toEqual(['junk']);
    expect(report.impacts.map((i) => i.id)).toEqual(['ok']);
  });

  it('uses the public network passphrase when none is given', () => {
    const publicEnvelope = new TransactionBuilder(new Account(ACCOUNT, '149'), {
      fee: '100',
      networkPassphrase: Networks.PUBLIC,
    })
      .addOperation(Operation.payment({ destination: OTHER, asset: Asset.native(), amount: '1' }))
      .setTimeout(0)
      .build()
      .toXDR();
    const report = analyzeBumpSequence({
      currentSeq: 100n,
      bumpTo: 200n,
      envelopes: [input('p', publicEnvelope)],
    });
    expect(report.impacts[0]?.hash).toMatch(/^[0-9a-f]{64}$/);
  });

  it('gives the same report for the same input in any order', () => {
    const a = input('a', envelope(150n));
    const b = input('b', envelope(300n));
    expect(analyze(100n, 200n, [a, b])).toEqual(analyze(100n, 200n, [b, a]));
  });
});

describe('parseEnvelopeFile', () => {
  it('reads one envelope per line, ignoring blanks and comments', () => {
    const text = `# staged\n${envelope(150n)}\n\n${envelope(160n)}\n`;
    const parsed = parseEnvelopeFile('queue.txt', text);
    expect(parsed.map((p) => p.id)).toEqual(['queue.txt#1', 'queue.txt#2']);
  });

  it('names a single-line file by its path', () => {
    expect(parseEnvelopeFile('one.xdr', `${envelope(150n)}\n`)[0]?.id).toBe('one.xdr');
  });

  it('reads a JSON array of strings or objects', () => {
    const xdr = envelope(150n);
    const parsed = parseEnvelopeFile(
      'q.json',
      JSON.stringify([xdr, { xdr, id: 'named' }, { xdr }]),
    );
    expect(parsed.map((p) => p.id)).toEqual(['q.json#1', 'named', 'q.json#3']);
  });

  it('returns nothing for an empty file and rejects bad JSON items', () => {
    expect(parseEnvelopeFile('e', '  \n')).toEqual([]);
    expect(() => parseEnvelopeFile('bad.json', '[1]')).toThrow(/item 1/);
    expect(() => parseEnvelopeFile('bad.json', '[{"x":1}]')).toThrow(/item 1/);
    expect(() => parseEnvelopeFile('bad.json', '[1')).toThrow();
  });
});

describe('networks and the class', () => {
  it('resolves network names and passes passphrases through', () => {
    expect(resolveNetworkPassphrase('public')).toBe(Networks.PUBLIC);
    expect(resolveNetworkPassphrase('mainnet')).toBe(Networks.PUBLIC);
    expect(resolveNetworkPassphrase('testnet')).toBe(Networks.TESTNET);
    expect(resolveNetworkPassphrase('futurenet')).toBe(Networks.FUTURENET);
    expect(resolveNetworkPassphrase('My Private Net')).toBe('My Private Net');
  });

  it('applies the configured defaults and renders', () => {
    const analyzer = new BumpSequenceAnalyzer({ networkPassphrase: PASS, warnHeadroom: 5n });
    const report = analyzer.analyze({
      currentSeq: '100',
      bumpTo: (INT64_MAX - 3n).toString(),
      envelopes: [input('e', envelope(150n))],
    });
    expect(report.findings.map((f) => f.id)).toContain('int64-near-exhaustion');
    expect(analyzer.render(report)).toContain('BumpSequence analysis');
  });
});

describe('renderBumpReport', () => {
  it('prints the effect, findings, table and ignored envelopes', () => {
    const report = analyzeBumpSequence({
      currentSeq: 100n,
      bumpTo: 200n,
      account: ACCOUNT,
      networkPassphrase: PASS,
      envelopes: [
        input('old', envelope(150n)),
        input('exact', envelope(200n)),
        input('theirs', envelope(150n, { source: OTHER })),
      ],
    });
    const text = renderBumpReport(report);
    expect(text).toContain('BumpSequence analysis: 100 -> bumpTo 200');
    expect(text).toContain('effect:          forward');
    expect(text).toContain('sequence after:  200');
    expect(text).toContain('[warning]');
    expect(text).toMatch(/sequence\s+result\s+now\s+envelope/);
    expect(text).toMatch(/150\s+invalidated\s+no\s+old/);
    expect(text).toMatch(/200\s+exact-boundary\s+no\s+exact/);
    expect(text).toContain('1 invalidated, 1 on the exact boundary, 0 preserved');
    expect(text).toContain('Ignored theirs');
  });

  it('prints a plain report when there are no envelopes or findings', () => {
    const text = renderBumpReport(analyze(100n, 200n));
    expect(text).not.toContain('Findings:');
    expect(text).not.toContain('Envelope impact:');
  });
});

describe('ordering and rendering details', () => {
  it('orders envelopes with the same sequence by id', () => {
    const xdr = envelope(150n);
    const report = analyze(100n, 200n, [input('b', xdr), input('a', xdr)]);
    expect(report.impacts.map((i) => i.id)).toEqual(['a', 'b']);
  });

  it('marks an envelope that can be submitted right away', () => {
    const report = analyze(100n, 200n, [input('next', envelope(201n))]);
    expect(renderBumpReport(report)).toMatch(/201\s+preserved\s+yes\s+next/);
  });

  it('keeps the message of a non-XDR failure readable', () => {
    const report = analyze(100n, 200n, [input('empty', '')]);
    expect(report.findings[0]?.message).toContain('empty is not a readable transaction envelope');
  });
});

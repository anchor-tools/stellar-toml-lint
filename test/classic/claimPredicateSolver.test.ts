import { Claimant, Keypair, xdr } from '@stellar/stellar-base';
import { describe, expect, it, vi } from 'vitest';
import {
  ClaimPredicateSolver,
  MAX_TIME,
  complementIntervals,
  decodeHorizonPredicate,
  normalizePredicate,
  predicateDepth,
  solvePredicate,
  unionIntervals,
} from '../../src/classic/claimPredicateSolver.js';

const NOW = 1_000n;
const solver = new ClaimPredicateSolver();
const abs = (t: string): xdr.ClaimPredicate => Claimant.predicateBeforeAbsoluteTime(t);
const rel = (t: string): xdr.ClaimPredicate => Claimant.predicateBeforeRelativeTime(t);
const { predicateNot: not, predicateAnd: and, predicateOr: or } = Claimant;
const audit = (p: xdr.ClaimPredicate, createdAt?: bigint) =>
  solver.audit(p.toXDR('base64'), {
    now: NOW,
    ...(createdAt !== undefined ? { createdAt } : {}),
  });
const codes = (r: { findings: { code: string }[] }): string[] => r.findings.map((f) => f.code);
const max = MAX_TIME.toString();
const anchor = Keypair.random().publicKey();
const user = Keypair.random().publicKey();
const json = (body: unknown, status = 200): Response =>
  new Response(JSON.stringify(body), { status });

describe('ClaimPredicateSolver.audit', () => {
  it('accepts an unconditional predicate', () => {
    const report = solver.audit(Claimant.predicateUnconditional().toXDR('base64'));
    expect(report).toMatchObject({ status: 'claimable', ok: true, predicate: { type: 'always' } });
  });

  it('proves T1 < T2 deadlocks and accepts the reverse', () => {
    const dead = audit(and(abs('2000'), not(abs('3000'))));
    expect(dead).toMatchObject({ status: 'unsatisfiable', windows: [], ok: false });
    expect(codes(dead)).toEqual(['UNSATISFIABLE_PREDICATE']);
    // Adjacent bounds share no second either.
    expect(audit(and(abs('2000'), not(abs('2000')))).status).toBe('unsatisfiable');
    expect(audit(and(abs('3000'), not(abs('2000'))))).toMatchObject({
      status: 'pending',
      windows: [{ start: '2000', end: '2999' }],
    });
  });

  it('treats the bound itself as expired', () => {
    expect(audit(abs('1000')).status).toBe('expired');
    expect(audit(abs('1001')).windows).toEqual([{ start: '1000', end: '1000' }]);
  });

  it('solves nested De Morgan predicates like their expanded form', () => {
    const report = audit(not(or(abs('2000'), not(abs('3000')))));
    expect(report.windows).toEqual([{ start: '2000', end: '2999' }]);
    expect(report.predicate).toEqual({
      type: 'and',
      children: [
        { type: 'not', child: { type: 'beforeAbsoluteTime', time: '2000' } },
        { type: 'beforeAbsoluteTime', time: '3000' },
      ],
    });
    expect(solvePredicate(report.predicate, NOW)).toEqual([{ start: 2000n, end: 2999n }]);
    expect(audit(not(and(abs('3000'), not(abs('2000'))))).windows).toEqual([
      { start: '1000', end: '1999' },
      { start: '3000', end: max },
    ]);
  });

  it('counts relative time from creation and saturates at int64', () => {
    expect(audit(rel('60')).windows).toEqual([{ start: '1000', end: '1059' }]);
    expect(audit(rel('60'), 900n).status).toBe('expired');
    expect(audit(rel('0')).status).toBe('unsatisfiable');
    expect(audit(rel(max)).windows).toEqual([{ start: '1000', end: `${MAX_TIME - 1n}` }]);
    expect(audit(not(abs(max))).windows).toEqual([{ start: max, end: max }]);
    expect(audit(abs('0')).status).toBe('unsatisfiable');
  });

  it('flags trees deeper than the protocol allows but still solves them', () => {
    let deep = abs('5000');
    for (let i = 0; i < 40; i++) deep = not(deep);
    const report = audit(deep);
    expect(codes(report)).toEqual(['MALFORMED_PREDICATE']);
    expect(report.status).toBe('claimable');
    expect(codes(audit(not(not(not(abs('5000'))))))).toEqual([]);
    expect(
      predicateDepth(
        decodeHorizonPredicate({ and: [{ not: { rel_before: '1' } }, { rel_before: '1' }] }),
      ),
    ).toBe(3);
  });

  it('rejects malformed XDR', () => {
    expect(() => solver.audit('%%%')).toThrow('Invalid ClaimPredicate XDR');
    expect(() => audit(xdr.ClaimPredicate.claimPredicateNot(null))).toThrow('no operand');
    expect(() => audit(xdr.ClaimPredicate.claimPredicateAnd([abs('1')]))).toThrow('exactly two');
    expect(() => audit(abs('-1'))).toThrow('out of range');
  });
});

describe('helpers', () => {
  it('decodes every Horizon form', () => {
    const at = (value: unknown) => solver.audit(value, { now: NOW }).windows;
    expect(at({ or: [{ abs_before: '1970-01-01T00:20:00Z' }, { rel_before: '10' }] })).toEqual([
      { start: '1000', end: '1199' },
    ]);
    expect(at({ abs_before: '+292277026596-12-04T15:30:07Z', abs_before_epoch: max })).toHaveLength(
      1,
    );
    expect(() => decodeHorizonPredicate({ abs_before: 'soon' })).toThrow('Invalid abs_before');
    expect(() => decodeHorizonPredicate(null)).toThrow('Unrecognized');
    expect(() => decodeHorizonPredicate('x')).toThrow('Unrecognized');
  });

  it('normalizes constants', () => {
    expect(normalizePredicate({ type: 'not', child: { type: 'always' } })).toEqual({
      type: 'never',
    });
    expect(normalizePredicate({ type: 'not', child: { type: 'never' } })).toEqual({
      type: 'always',
    });
    expect(normalizePredicate({ type: 'never' })).toEqual({ type: 'never' });
    expect(solvePredicate({ type: 'never' }, 0n)).toEqual([]);
  });

  it('merges adjacent intervals and complements everything', () => {
    expect(unionIntervals([{ start: 0n, end: 4n }], [{ start: 5n, end: 9n }])).toEqual([
      { start: 0n, end: 9n },
    ]);
    expect(complementIntervals([{ start: 0n, end: MAX_TIME }])).toEqual([]);
  });
});

describe('auditBalance', () => {
  const always = { unconditional: true };
  const expired = { abs_before_epoch: '10' };

  it('accepts an open-ended anchor reclaim, or clawback', () => {
    const claimants = [
      { destination: user, predicate: { abs_before_epoch: '2000' } },
      { destination: anchor, predicate: { not: { abs_before_epoch: '2000' } } },
    ];
    expect(
      solver.auditBalance({ claimants }, { now: NOW, anchorAccounts: [anchor] }),
    ).toMatchObject({
      stuck: false,
      hasReclaimFallback: true,
      findings: [],
      ok: true,
    });
    const clawback = { clawbackEnabled: true, claimants: claimants.slice(0, 1) };
    expect(solver.auditBalance(clawback, { now: NOW }).findings).toEqual([]);
  });

  it('warns without a fallback, including one that expires', () => {
    expect(
      codes(solver.auditBalance({ claimants: [{ destination: user, predicate: always }] })),
    ).toEqual(['MISSING_RECLAIM_FALLBACK']);
    const report = solver.auditBalance(
      {
        sponsor: anchor,
        claimants: [{ destination: anchor, predicate: { abs_before_epoch: '2000' } }],
      },
      { now: NOW },
    );
    expect(codes(report)).toEqual(['MISSING_RECLAIM_FALLBACK']);
  });

  it('reports a deadlock only when every claimant is dead', () => {
    const dead = { destination: user, predicate: expired };
    const partial = solver.auditBalance(
      { id: 'b', sponsor: anchor, claimants: [dead, { destination: anchor, predicate: always }] },
      { now: NOW },
    );
    expect(partial).toMatchObject({ stuck: false, ok: true });
    const stuck = solver.auditBalance({ id: 'b', claimants: [dead] }, { now: NOW });
    expect(stuck).toMatchObject({ stuck: true, ok: false });
    expect(codes(stuck)).toContain('UNCLAIMABLE_FUNDS');
    const recoverable = solver.auditBalance(
      { clawbackEnabled: true, claimants: [dead] },
      { now: NOW },
    );
    expect(recoverable.findings.at(-1)?.message).toContain('issuer clawback');
  });

  it('does not call undecodable or over-deep predicates a deadlock', () => {
    const report = solver.auditBalance({ claimants: [{ destination: user, predicate: {} }] });
    expect(report).toMatchObject({ stuck: false, ok: false, claimants: [{ status: 'malformed' }] });
    const deep = { not: { not: { not: { not: { abs_before_epoch: '2000' } } } } };
    const tooDeep = solver.auditBalance(
      { claimants: [{ destination: user, predicate: deep }] },
      { now: NOW },
    );
    expect(tooDeep.findings[0]).toMatchObject({ code: 'MALFORMED_PREDICATE', severity: 'high' });
  });
});

describe('auditSponsors', () => {
  const record = (id: number, extra: object = {}): object => ({
    id: `b${id}`,
    paging_token: `t${id}`,
    last_modified_time: '1970-01-01T00:10:00Z',
    flags: { clawback_enabled: false },
    claimants: [{ destination: user, predicate: { rel_before: '100' } }],
    ...extra,
  });

  it('flags stuck live balances and dedupes sponsors', async () => {
    const fetchImpl = vi.fn(async () =>
      json({
        _embedded: {
          records: [record(1), record(2, { last_modified_time: null, flags: undefined })],
        },
      }),
    );
    const report = await solver.auditSponsors([anchor, anchor], { fetchImpl, now: NOW });
    expect(fetchImpl).toHaveBeenCalledTimes(1);
    expect(report).toMatchObject({ balancesChecked: 2, sponsors: [anchor], ok: false });
    expect(report.balances.map((b) => b.stuck)).toEqual([true, false]);
  });

  it('pages by cursor and reports truncation', async () => {
    const full = Array.from({ length: 200 }, (_, i) => record(i));
    const urls: string[] = [];
    const fetchImpl = async (url: unknown): Promise<Response> => {
      urls.push(String(url));
      return json({ _embedded: { records: full } });
    };
    const report = await solver.auditSponsors([anchor], {
      fetchImpl: fetchImpl as typeof fetch,
      horizonUrl: 'https://h.test/',
      anchorAccounts: [user],
      maxPages: 2,
    });
    expect(urls[1]).toBe(
      `https://h.test/claimable_balances?sponsor=${anchor}&limit=200&cursor=t199`,
    );
    expect(report.balancesChecked).toBe(400);
    expect(codes(report)).toContain('RESULTS_TRUNCATED');
  });

  it('treats 404 as empty, surfaces other failures and rejects bad accounts', async () => {
    vi.stubGlobal('fetch', async () => json({}, 404));
    try {
      expect(await solver.auditSponsors([anchor])).toMatchObject({ balancesChecked: 0, ok: true });
    } finally {
      vi.unstubAllGlobals();
    }
    const fetchImpl = async (): Promise<Response> => json({}, 500);
    await expect(solver.auditSponsors([anchor], { fetchImpl })).rejects.toThrow('HTTP 500');
    await expect(solver.auditSponsors(['GBAD'])).rejects.toThrow('Invalid sponsor');
  });
});

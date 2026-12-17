import { describe, expect, it, vi } from 'vitest';
import { Account, Keypair, TransactionBuilder } from '@stellar/stellar-base';
import {
  CLOCK_SKEW_RULES,
  ClockSkewToleranceAuditor,
  decodeChallengeTimeBounds,
  decodeJwtClaims,
  runClockSkewCli,
} from '../src/resilience/clockSkewAuditor.js';

const PASSPHRASE = 'Test SDF Network ; September 2015';

function challengeXdr(minTime: number, maxTime: number): string {
  const account = new Account(Keypair.random().publicKey(), '1');
  const tx = new TransactionBuilder(account, {
    fee: '100',
    networkPassphrase: PASSPHRASE,
    timebounds: { minTime: String(minTime), maxTime: String(maxTime) },
  }).build();
  return tx.toXDR();
}

function jwt(claims: Record<string, unknown>): string {
  const header = Buffer.from(JSON.stringify({ alg: 'none', typ: 'JWT' })).toString('base64url');
  const payload = Buffer.from(JSON.stringify(claims)).toString('base64url');
  return `${header}.${payload}.signature`;
}

describe('ClockSkewToleranceAuditor', () => {
  it('estimates offset from Date header with RTT/2 compensation', () => {
    const auditor = new ClockSkewToleranceAuditor();
    // Sent at 0s, received at 2s => midpoint 1s. Server says 11s => offset +10s.
    const offset = auditor.estimateOffsetFromDateHeader(new Date(11_000).toUTCString(), 0, 2000);
    expect(offset).toBeCloseTo(10, 3);
  });

  it('returns null for missing or invalid Date headers', () => {
    const auditor = new ClockSkewToleranceAuditor();
    expect(auditor.estimateOffsetFromDateHeader(null, 0, 1000)).toBeNull();
    expect(auditor.estimateOffsetFromDateHeader('   ', 0, 1000)).toBeNull();
    expect(auditor.estimateOffsetFromDateHeader('not a date', 0, 1000)).toBeNull();
  });

  it('estimates challenge offset from minTime with half-RTT compensation', () => {
    const auditor = new ClockSkewToleranceAuditor();
    // Reference midpoint is 10s; server minTime 55s => offset +45s.
    expect(auditor.estimateOffsetFromChallengeMinTime(55, 9000, 11_000)).toBeCloseTo(45, 6);
  });

  it('emits warning and error clock-drift findings above thresholds', () => {
    const auditor = new ClockSkewToleranceAuditor();
    expect(auditor.checkClockDrift(2)).toEqual([]);
    expect(auditor.checkClockDrift(5)).toEqual([]);
    const warn = auditor.checkClockDrift(10);
    expect(warn[0]?.rule).toBe(CLOCK_SKEW_RULES.drift);
    expect(warn[0]?.severity).toBe('warning');
    const error = auditor.checkClockDrift(-45);
    expect(error[0]?.severity).toBe('error');
    expect(error[0]?.message).toContain('-45.0s');
  });

  it('flags short, long, empty, and non-finite challenge windows', () => {
    const auditor = new ClockSkewToleranceAuditor();
    expect(auditor.checkChallengeWindow(1000, 1300)).toEqual([]);

    const short = auditor.checkChallengeWindow(1000, 1030);
    expect(short[0]?.rule).toBe(CLOCK_SKEW_RULES.shortWindow);

    const long = auditor.checkChallengeWindow(1000, 2000);
    expect(long[0]?.rule).toBe(CLOCK_SKEW_RULES.longWindow);

    expect(auditor.checkChallengeWindow(1000, 1000)[0]?.rule).toBe(CLOCK_SKEW_RULES.invalidWindow);
    expect(auditor.checkChallengeWindow(Number.NaN, 1000)[0]?.rule).toBe(
      CLOCK_SKEW_RULES.invalidWindow,
    );
  });

  it('flags future-dated JWT iat/nbf, expired exp, and inverted ranges', () => {
    const auditor = new ClockSkewToleranceAuditor();
    expect(auditor.auditJwtClaims({ iat: 1000, nbf: 1000, exp: 2000 }, 1000)).toEqual([]);

    const future = auditor.auditJwtClaims({ iat: 1100, nbf: 1100, exp: 2000 }, 1000);
    expect(future.filter((f) => f.rule === CLOCK_SKEW_RULES.jwtFuture)).toHaveLength(2);

    const expired = auditor.auditJwtClaims({ exp: 900 }, 1000);
    expect(expired[0]?.rule).toBe(CLOCK_SKEW_RULES.jwtExpired);

    const inverted = auditor.auditJwtClaims({ nbf: 1000, exp: 1000 }, 900);
    expect(inverted.some((f) => f.message.includes('exp must be greater'))).toBe(true);
  });

  it('decodes JWT claims and rejects malformed tokens', () => {
    expect(decodeJwtClaims(jwt({ iat: 10, nbf: 11, exp: 20 }))).toEqual({
      iat: 10,
      nbf: 11,
      exp: 20,
    });
    expect(decodeJwtClaims('not-a-jwt')).toBeNull();
    expect(decodeJwtClaims('a..c')).toBeNull();
    expect(decodeJwtClaims('a.' + Buffer.from('[1]').toString('base64url') + '.c')).toBeNull();
    expect(decodeJwtClaims('a.' + Buffer.from('{bad').toString('base64url') + '.c')).toBeNull();
  });

  it('decodes challenge TimeBounds from XDR and rejects garbage', () => {
    const bounds = decodeChallengeTimeBounds(challengeXdr(1000, 1300), PASSPHRASE);
    expect(bounds).toEqual({ minTime: 1000, maxTime: 1300 });
    expect(decodeChallengeTimeBounds('not-xdr', PASSPHRASE)).toBeNull();
  });

  it('audits an accurate clock over HTTP with no findings', async () => {
    const now = 1_700_000_000_000;
    const fetchImpl = vi.fn(async () => {
      return new Response(
        JSON.stringify({
          transaction: challengeXdr(1_700_000_000, 1_700_000_300),
          network_passphrase: PASSPHRASE,
        }),
        { status: 200, headers: { date: new Date(now).toUTCString() } },
      );
    });
    const auditor = new ClockSkewToleranceAuditor({ now: () => now, fetchImpl });
    const report = await auditor.audit({ domain: 'anchor.example' });
    expect(report.ok).toBe(true);
    expect(report.findings).toEqual([]);
    expect(report.serverOffsetSeconds).toBeCloseTo(0, 3);
    expect(report.timeBounds).toEqual({ minTime: 1_700_000_000, maxTime: 1_700_000_300 });
  });

  it('flags a +45s leading clock as an error and short/long windows', async () => {
    const reference = 1_700_000_000_000;
    const server = reference + 45_000;
    const fetchImpl = async () =>
      new Response(
        JSON.stringify({
          transaction: challengeXdr(server / 1000, server / 1000 + 10),
          network_passphrase: PASSPHRASE,
        }),
        { status: 200, headers: { date: new Date(server).toUTCString() } },
      );
    const auditor = new ClockSkewToleranceAuditor({
      now: () => reference,
      fetchImpl,
    });
    const report = await auditor.audit({ domain: 'anchor.example' });
    expect(report.ok).toBe(false);
    expect(report.serverOffsetSeconds).toBeCloseTo(45, 0);
    expect(
      report.findings.some((f) => f.rule === CLOCK_SKEW_RULES.drift && f.severity === 'error'),
    ).toBe(true);
    expect(report.findings.some((f) => f.rule === CLOCK_SKEW_RULES.shortWindow)).toBe(true);
  });

  it('flags a -120s lagging clock and long challenge window', async () => {
    const reference = 1_700_000_000_000;
    const server = reference - 120_000;
    const fetchImpl = async () =>
      new Response(
        JSON.stringify({
          transaction: challengeXdr(server / 1000, server / 1000 + 1200),
          network_passphrase: PASSPHRASE,
        }),
        { status: 200, headers: { date: new Date(server).toUTCString() } },
      );
    const auditor = new ClockSkewToleranceAuditor({ now: () => reference, fetchImpl });
    const report = await auditor.audit({ domain: 'anchor.example' });
    expect(report.ok).toBe(false);
    expect(report.findings.some((f) => f.rule === CLOCK_SKEW_RULES.longWindow)).toBe(true);
    expect(report.findings.some((f) => f.rule === CLOCK_SKEW_RULES.drift)).toBe(true);
  });

  it('audits JWT future-dated nbf and malformed JWTs', async () => {
    const reference = 1_700_000_000_000;
    const fetchImpl = async () =>
      new Response(
        JSON.stringify({
          transaction: challengeXdr(reference / 1000, reference / 1000 + 300),
          network_passphrase: PASSPHRASE,
        }),
        { status: 200, headers: { date: new Date(reference).toUTCString() } },
      );
    const auditor = new ClockSkewToleranceAuditor({ now: () => reference, fetchImpl });

    const found = await auditor.audit({
      domain: 'anchor.example',
      jwt: jwt({ iat: reference / 1000 + 60, nbf: reference / 1000 + 60 }),
    });
    expect(found.findings.some((f) => f.rule === CLOCK_SKEW_RULES.jwtFuture)).toBe(true);

    const bad = await auditor.audit({ domain: 'anchor.example', jwt: 'broken' });
    expect(bad.findings.some((f) => f.rule === CLOCK_SKEW_RULES.jwtMalformed)).toBe(true);
  });

  it('returns a finding when the challenge fails or is malformed', async () => {
    const now = 1_700_000_000_000;

    const unreachable = await new ClockSkewToleranceAuditor({
      now: () => now,
      fetchImpl: async () => {
        throw new Error('boom');
      },
    }).audit({ domain: 'anchor.example' });
    expect(unreachable.findings[0]?.rule).toBe(CLOCK_SKEW_RULES.unreachable);
    expect(unreachable.ok).toBe(false);

    const httpError = await new ClockSkewToleranceAuditor({
      now: () => now,
      fetchImpl: async () => new Response('no', { status: 503 }),
    }).audit({ domain: 'anchor.example' });
    expect(httpError.findings[0]?.message).toContain('HTTP 503');
    expect(httpError.ok).toBe(false);

    const malformed = await new ClockSkewToleranceAuditor({
      now: () => now,
      fetchImpl: async () => new Response('not json', { status: 200 }),
    }).audit({ domain: 'anchor.example' });
    expect(malformed.findings[0]?.rule).toBe(CLOCK_SKEW_RULES.unreachable);
    expect(malformed.timeBounds).toBeNull();

    const missingKeys = await new ClockSkewToleranceAuditor({
      now: () => now,
      fetchImpl: async () => new Response(JSON.stringify({ fixture: true }), { status: 200 }),
    }).audit({ domain: 'anchor.example' });
    expect(missingKeys.findings[0]?.rule).toBe(CLOCK_SKEW_RULES.unreachable);
  });

  it('uses challenge minTime offset when the Date header is missing', async () => {
    const reference = 1_700_000_000_000;
    const fetchImpl = async () =>
      new Response(
        JSON.stringify({
          transaction: challengeXdr(reference / 1000, reference / 1000 + 300),
          network_passphrase: PASSPHRASE,
        }),
        { status: 200 },
      );
    const auditor = new ClockSkewToleranceAuditor({ now: () => reference, fetchImpl });
    const report = await auditor.audit({ domain: 'anchor.example' });
    expect(report.dateHeaderOffsetSeconds).toBeNull();
    expect(report.challengeOffsetSeconds).toBeCloseTo(0, 3);
    expect(report.serverOffsetSeconds).toBeCloseTo(0, 3);
  });
});

describe('runClockSkewCli', () => {
  function capture(): { out: string[]; err: string[]; restore: () => void } {
    const out: string[] = [];
    const err: string[] = [];
    const outSpy = vi.spyOn(process.stdout, 'write').mockImplementation((chunk: unknown) => {
      out.push(String(chunk));
      return true;
    });
    const errSpy = vi.spyOn(process.stderr, 'write').mockImplementation((chunk: unknown) => {
      err.push(String(chunk));
      return true;
    });
    return {
      out,
      err,
      restore: () => {
        outSpy.mockRestore();
        errSpy.mockRestore();
      },
    };
  }

  it('requires --domain and rejects bad arguments', async () => {
    const io = capture();
    try {
      expect(await runClockSkewCli([])).toBe(2);
      expect(await runClockSkewCli(['--domain'])).toBe(2);
      expect(await runClockSkewCli(['--jwt'])).toBe(2);
      expect(await runClockSkewCli(['--wat'])).toBe(2);
      expect(await runClockSkewCli(['--help'])).toBe(0);
      expect(io.err.join('')).toContain('--domain is required');
      expect(io.out.join('')).toContain('USAGE');
    } finally {
      io.restore();
    }
  });

  it('prints JSON and text reports and sets exit codes', async () => {
    const reference = 1_700_000_000_000;
    const fetchImpl = async () =>
      new Response(
        JSON.stringify({
          transaction: challengeXdr(reference / 1000, reference / 1000 + 300),
          network_passphrase: PASSPHRASE,
        }),
        { status: 200, headers: { date: new Date(reference).toUTCString() } },
      );

    const io = capture();
    try {
      expect(
        await runClockSkewCli(['--domain', 'anchor.example', '--json'], {
          fetchImpl,
          now: () => reference,
        }),
      ).toBe(0);
      expect(JSON.parse(io.out.join('')).domain).toBe('anchor.example');

      const failing = async () =>
        new Response(
          JSON.stringify({ transaction: challengeXdr(1000, 1030), network_passphrase: PASSPHRASE }),
          { status: 200, headers: { date: new Date(reference + 60_000).toUTCString() } },
        );
      expect(
        await runClockSkewCli(['-d', 'anchor.example', '--jwt', jwt({ iat: 1 })], {
          fetchImpl: failing,
          now: () => reference,
        }),
      ).toBe(1);
      expect(io.out.join('')).toContain('Server clock offset');

      const failingJson = async () =>
        new Response(
          JSON.stringify({ transaction: challengeXdr(1000, 1030), network_passphrase: PASSPHRASE }),
          { status: 200, headers: { date: new Date(reference + 60_000).toUTCString() } },
        );
      expect(
        await runClockSkewCli(['-d', 'anchor.example'], {
          fetchImpl: failingJson,
          now: () => reference,
        }),
      ).toBe(1);

      expect(
        await runClockSkewCli(['-d', 'anchor.example'], {
          fetchImpl: (async () => {
            throw new Error('offline');
          }) as unknown as typeof fetch,
          now: () => reference,
        }),
      ).toBe(1);
      expect(io.out.join('')).toContain('Server clock offset: unknown');

      const cleanFetch = async () =>
        new Response(
          JSON.stringify({
            transaction: challengeXdr(reference / 1000, reference / 1000 + 300),
            network_passphrase: PASSPHRASE,
          }),
          { status: 200, headers: { date: new Date(reference).toUTCString() } },
        );
      expect(
        await runClockSkewCli(['-d', 'anchor.example'], {
          fetchImpl: cleanFetch,
          now: () => reference,
        }),
      ).toBe(0);
      expect(io.out.join('')).toContain('No clock-skew issues found.');
    } finally {
      io.restore();
    }
  });
});

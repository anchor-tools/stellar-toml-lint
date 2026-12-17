import { describe, expect, it, vi } from 'vitest';
import {
  IDEMPOTENCY_RULES,
  IdempotencyKeyVerifier,
  isLocalhostUrl,
  isValidIdempotencyKey,
  runIdempotencyCli,
} from '../src/resilience/idempotencyKeyVerifier.js';

function jsonResponse(
  body: unknown,
  status = 200,
  headers: Record<string, string> = {},
): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json', ...headers },
  });
}

function queued(responses: (() => Response | Promise<Response>)[]): typeof fetch {
  let index = 0;
  return vi.fn(async () => {
    const next = responses[index];
    index += 1;
    if (next === undefined) throw new Error('unexpected request');
    return next();
  }) as unknown as typeof fetch;
}

const KEY1 = '11111111-1111-4111-8111-111111111111';
const KEY2 = '22222222-2222-4222-8222-222222222222';

describe('idempotency key helpers', () => {
  it('accepts UUIDv4 and high-entropy keys and rejects weak values', () => {
    expect(isValidIdempotencyKey(KEY1)).toBe(true);
    expect(isValidIdempotencyKey('0123456789abcdef0123456789abcdef')).toBe(true);
    expect(isValidIdempotencyKey('abcdef1234567890')).toBe(true);
    expect(isValidIdempotencyKey('short')).toBe(false);
    expect(isValidIdempotencyKey('aaaaaaaaaaaaaaaa')).toBe(false);
    expect(isValidIdempotencyKey('abcdefghijklmnop')).toBe(false);
  });

  it('detects localhost URLs', () => {
    expect(isLocalhostUrl('http://localhost:8080/quote')).toBe(true);
    expect(isLocalhostUrl('http://127.0.0.1:3000/transactions')).toBe(true);
    expect(isLocalhostUrl('http://[::1]:3000/')).toBe(true);
    expect(isLocalhostUrl('http://api.localhost/')).toBe(true);
    expect(isLocalhostUrl('https://anchor.example/transactions')).toBe(false);
    expect(isLocalhostUrl('not-a-url')).toBe(false);
  });
});

describe('IdempotencyKeyVerifier', () => {
  const url = 'http://localhost:8080/transactions';

  it('passes all invariants on a compliant server', async () => {
    const fetchImpl = queued([
      () => jsonResponse({ id: 'tx-1' }, 201, { 'idempotency-key': KEY1 }),
      () =>
        jsonResponse(
          { id: 'tx-1' },
          200,
          { 'idempotency-key': KEY1, 'idempotent-replayed': 'true' },
        ),
      () => jsonResponse({ error: 'conflict' }, 409),
      () => jsonResponse({ id: 'tx-2' }, 200, { 'idempotency-key': KEY2 }),
      () => jsonResponse({ error: 'conflict' }, 409),
    ]);
    const keys = [KEY1, KEY2];
    const verifier = new IdempotencyKeyVerifier({
      fetchImpl,
      keyGenerator: () => keys.shift() as string,
    });
    const report = await verifier.verify(url);
    expect(report.ok).toBe(true);
    expect(report.findings).toEqual([]);
    expect(report.checks.every((check) => check.passed)).toBe(true);
    expect(fetchImpl).toHaveBeenCalledTimes(5);
  });

  it('flags a duplicate-creating replay bug', async () => {
    const fetchImpl = queued([
      () => jsonResponse({ transaction_id: 'tx-1' }, 201, { 'idempotency-key': KEY1 }),
      () =>
        jsonResponse(
          { transaction_id: 'tx-2' },
          201,
          { 'idempotency-key': KEY1, 'idempotent-replayed': 'true' },
        ),
      () => jsonResponse({}, 409),
      () => jsonResponse({ id: 'tx-3' }, 200, { 'idempotency-key': KEY2 }),
      () => jsonResponse({}, 409),
    ]);
    const keys = [KEY1, KEY2];
    const verifier = new IdempotencyKeyVerifier({
      fetchImpl,
      keyGenerator: () => keys.shift() as string,
    });
    const report = await verifier.verify(url);
    expect(report.ok).toBe(false);
    expect(report.findings.some((f) => f.rule === IDEMPOTENCY_RULES.replay)).toBe(true);
  });

  it('flags a payload-conflict blind server', async () => {
    const fetchImpl = queued([
      () => jsonResponse({ id: 'tx-1' }, 201, { 'idempotency-key': KEY1 }),
      () =>
        jsonResponse(
          { id: 'tx-1' },
          200,
          { 'idempotency-key': KEY1, 'idempotent-replayed': 'true' },
        ),
      () => jsonResponse({ id: 'tx-1' }, 200),
      () => jsonResponse({ id: 'tx-2' }, 200, { 'idempotency-key': KEY2 }),
      () => jsonResponse({}, 409),
    ]);
    const keys = [KEY1, KEY2];
    const verifier = new IdempotencyKeyVerifier({
      fetchImpl,
      keyGenerator: () => keys.shift() as string,
    });
    const report = await verifier.verify(url);
    expect(report.ok).toBe(false);
    expect(report.findings.some((f) => f.rule === IDEMPOTENCY_RULES.payloadConflict)).toBe(true);
  });

  it('flags concurrent requests racing into duplicate rows', async () => {
    const fetchImpl = queued([
      () => jsonResponse({ id: 'tx-1' }, 201, { 'idempotency-key': KEY1 }),
      () =>
        jsonResponse(
          { id: 'tx-1' },
          200,
          { 'idempotency-key': KEY1, 'idempotent-replayed': 'true' },
        ),
      () => jsonResponse({}, 422),
      () => jsonResponse({ id: 'tx-2' }, 200, { 'idempotency-key': KEY2 }),
      () => jsonResponse({ id: 'tx-3' }, 200, { 'idempotency-key': KEY2 }),
    ]);
    const keys = [KEY1, KEY2];
    const verifier = new IdempotencyKeyVerifier({
      fetchImpl,
      keyGenerator: () => keys.shift() as string,
    });
    const report = await verifier.verify(url);
    expect(report.ok).toBe(false);
    expect(report.findings.some((f) => f.rule === IDEMPOTENCY_RULES.concurrent)).toBe(true);
  });

  it('warns on missing or mismatched echo headers and weak generated keys', async () => {
    const fetchImpl = queued([
      () => jsonResponse({ id: 'tx-1' }, 201),
      () => jsonResponse({ id: 'tx-1' }, 200, { 'idempotency-key': 'wrong' }),
      () => jsonResponse({}, 409),
      () => jsonResponse({ id: 'tx-2' }, 200),
      () => jsonResponse({}, 409),
    ]);
    const keys = ['weak', 'weak2'];
    const verifier = new IdempotencyKeyVerifier({
      fetchImpl,
      keyGenerator: () => keys.shift() as string,
    });
    const report = await verifier.verify(url);
    expect(report.ok).toBe(true);
    const echo = report.findings.filter((f) => f.rule === IDEMPOTENCY_RULES.headerEcho);
    expect(echo.length).toBeGreaterThanOrEqual(3);
    expect(report.findings.filter((f) => f.rule === IDEMPOTENCY_RULES.keyFormat)).toHaveLength(2);
  });

  it('refuses non-localhost targets unless sandbox is enabled', async () => {
    const verifier = new IdempotencyKeyVerifier({ fetchImpl: vi.fn() as unknown as typeof fetch });
    await expect(verifier.verify('https://anchor.example/transactions')).rejects.toThrow(
      /--sandbox/,
    );
    expect(verifier).toBeDefined();
  });

  it('handles network failures at each stage', async () => {
    const keys = () => {
      const list = [KEY1, KEY2, KEY2, KEY2];
      return () => list.shift() as string;
    };

    const firstFail = new IdempotencyKeyVerifier({
      fetchImpl: (async () => {
        throw new Error('offline');
      }) as unknown as typeof fetch,
      keyGenerator: keys(),
    });
    const r1 = await firstFail.verify(url);
    expect(r1.ok).toBe(false);
    expect(r1.checks[0]?.rule).toBe(IDEMPOTENCY_RULES.unreachable);

    let call = 0;
    const failAt =
      (failOn: number): typeof fetch =>
      (async () => {
        call += 1;
        if (call === failOn) throw new Error('stage failed');
        return jsonResponse({ id: `tx-${call}` }, 200, {
          'idempotency-key': call <= 2 ? KEY1 : KEY2,
          'idempotent-replayed': 'true',
        });
      }) as unknown as typeof fetch;

    call = 0;
    const replayFail = new IdempotencyKeyVerifier({
      fetchImpl: failAt(2),
      keyGenerator: () => KEY1,
    });
    const r2 = await replayFail.verify(url);
    expect(r2.ok).toBe(false);
    expect(r2.findings.some((f) => f.message.includes('Replay request failed'))).toBe(true);

    call = 0;
    const mismatchFail = new IdempotencyKeyVerifier({
      fetchImpl: failAt(3),
      keyGenerator: () => KEY1,
    });
    const r3 = await mismatchFail.verify(url);
    expect(r3.findings.some((f) => f.message.includes('Payload mismatch request failed'))).toBe(true);

    call = 0;
    const concurrentFail = new IdempotencyKeyVerifier({
      fetchImpl: failAt(4),
      keyGenerator: () => KEY1,
    });
    const r4 = await concurrentFail.verify(url);
    expect(r4.findings.some((f) => f.message.includes('Concurrent request failed'))).toBe(true);
  });

  it('allows non-localhost targets when sandbox is set and tolerates non-JSON bodies', async () => {
    const fetchImpl = queued([
      () => new Response('created', { status: 201, headers: { 'idempotency-key': KEY1 } }),
      () =>
        new Response('ok', {
          status: 200,
          headers: { 'idempotency-key': KEY1, 'idempotent-replayed': 'true' },
        }),
      () => new Response('conflict', { status: 409 }),
      () => jsonResponse({ id: 'tx-2' }, 200, { 'idempotency-key': KEY2 }),
      () => jsonResponse({}, 409),
    ]);
    const keys = [KEY1, KEY2];
    const verifier = new IdempotencyKeyVerifier({
      fetchImpl,
      keyGenerator: () => keys.shift() as string,
    });
    const report = await verifier.verify('https://sandbox.example/transactions', { sandbox: true });
    expect(report.ok).toBe(true);
  });
});

describe('runIdempotencyCli', () => {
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
    return { out, err, restore: () => { outSpy.mockRestore(); errSpy.mockRestore(); } };
  }

  it('validates arguments', async () => {
    const io = capture();
    try {
      expect(await runIdempotencyCli([])).toBe(2);
      expect(await runIdempotencyCli(['--url'])).toBe(2);
      expect(await runIdempotencyCli(['--url', 'not a url'])).toBe(2);
      expect(await runIdempotencyCli(['--bogus'])).toBe(2);
      expect(await runIdempotencyCli(['--help'])).toBe(0);
      expect(io.err.join('')).toContain('--url is required');
      expect(io.out.join('')).toContain('USAGE');
    } finally {
      io.restore();
    }
  });

  it('prints JSON and text reports and handles guardrail errors', async () => {
    const io = capture();
    const keys = () => {
      const list = [KEY1, KEY2, KEY1, KEY2];
      return () => list.shift() as string;
    };
    const fetchImpl = queued([
      () => jsonResponse({ id: 'tx-1' }, 201, { 'idempotency-key': KEY1 }),
      () =>
        jsonResponse(
          { id: 'tx-1' },
          200,
          { 'idempotency-key': KEY1, 'idempotent-replayed': 'true' },
        ),
      () => jsonResponse({}, 409),
      () => jsonResponse({ id: 'tx-2' }, 200, { 'idempotency-key': KEY2 }),
      () => jsonResponse({}, 409),
    ]);
    try {
      expect(
        await runIdempotencyCli(['--url', 'http://localhost:8080/tx', '--json'], {
          fetchImpl,
          keyGenerator: keys(),
        }),
      ).toBe(0);
      expect(JSON.parse(io.out.join('')).ok).toBe(true);

      const secondKeys = () => {
        const list = [KEY1, KEY2];
        return () => list.shift() as string;
      };
      const secondFetch = queued([
        () => jsonResponse({ id: 'tx-1' }, 201, { 'idempotency-key': KEY1 }),
        () =>
          jsonResponse(
            { id: 'tx-1' },
            200,
            { 'idempotency-key': KEY1, 'idempotent-replayed': 'true' },
          ),
        () => jsonResponse({}, 409),
        () => jsonResponse({ id: 'tx-2' }, 200, { 'idempotency-key': KEY2 }),
        () => jsonResponse({}, 409),
      ]);
      expect(
        await runIdempotencyCli(['-u', 'http://localhost:8080/tx'], {
          fetchImpl: secondFetch,
          keyGenerator: secondKeys(),
        }),
      ).toBe(0);
      expect(io.out.join('')).toContain('PASS');

      const failing = queued([
        () => jsonResponse({ id: 'tx-1' }, 201, { 'idempotency-key': KEY1 }),
        () => jsonResponse({ id: 'tx-2' }, 201, { 'idempotency-key': KEY1 }),
        () => jsonResponse({}, 409),
        () => jsonResponse({ id: 'tx-3' }, 200, { 'idempotency-key': KEY2 }),
        () => jsonResponse({}, 409),
      ]);
      expect(
        await runIdempotencyCli(['--url', 'http://localhost:8080/tx', '--json'], {
          fetchImpl: failing,
          keyGenerator: (() => {
            const list = [KEY1, KEY2];
            return () => list.shift() as string;
          })(),
        }),
      ).toBe(1);

      expect(
        await runIdempotencyCli(['--url', 'https://anchor.example/tx'], {
          fetchImpl: queued([]),
        }),
      ).toBe(2);
      expect(io.err.join('')).toContain('--sandbox');

      const sandboxFetch = queued([
        () => jsonResponse({ id: 'tx-1' }, 201, { 'idempotency-key': KEY1 }),
        () => jsonResponse({ id: 'tx-2' }, 201, { 'idempotency-key': KEY1 }),
        () => jsonResponse({}, 409),
        () => jsonResponse({ id: 'tx-3' }, 200, { 'idempotency-key': KEY2 }),
        () => jsonResponse({}, 409),
      ]);
      expect(
        await runIdempotencyCli(
          ['--url', 'https://sandbox.example/tx', '--sandbox'],
          {
            fetchImpl: sandboxFetch,
            keyGenerator: (() => {
              const list = [KEY1, KEY2];
              return () => list.shift() as string;
            })(),
          },
        ),
      ).toBe(1);
      expect(io.out.join('')).toContain('[error]');
    } finally {
      io.restore();
    }
  });
});

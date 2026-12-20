import { describe, expect, it } from 'vitest';
import { xdr } from '@stellar/stellar-base';
import {
  AsyncTxSubmissionVerifier,
  MockHorizonAsyncSimulator,
} from '../src/horizon/asyncTxVerifier.js';

const HASH = 'b'.repeat(64);

function resultXdr(result: xdr.TransactionResultResult): string {
  return new xdr.TransactionResult({
    feeCharged: xdr.Int64.fromString('100'),
    result,
    ext: new xdr.TransactionResultExt(0),
  }).toXDR('base64');
}

function innerResultXdr(result: xdr.InnerTransactionResultResult): xdr.InnerTransactionResult {
  return new xdr.InnerTransactionResult({
    feeCharged: xdr.Int64.fromString('50'),
    result,
    ext: new xdr.InnerTransactionResultExt(0),
  });
}

const paymentSuccess = xdr.OperationResult.opInner(
  xdr.OperationResultTr.payment(xdr.PaymentResult.paymentSuccess()),
);
const paymentUnderfunded = xdr.OperationResult.opInner(
  xdr.OperationResultTr.payment(xdr.PaymentResult.paymentUnderfunded()),
);

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json' },
  });
}

describe('AsyncTxSubmissionVerifier.checkHorizonSupport', () => {
  it('reports support when _links.transactions_async.href exists', async () => {
    const verifier = new AsyncTxSubmissionVerifier();
    const result = await verifier.checkHorizonSupport('https://horizon.example/', async () =>
      jsonResponse({
        _links: { transactions_async: { href: 'https://horizon.example/transactions_async' } },
      }),
    );
    expect(result).toEqual({
      supported: true,
      href: 'https://horizon.example/transactions_async',
    });
  });

  it('reports every unsupported root shape and network failure', async () => {
    const verifier = new AsyncTxSubmissionVerifier();
    const throwing = (async () => {
      throw new Error('offline');
    }) as unknown as typeof fetch;
    expect((await verifier.checkHorizonSupport('https://h', throwing)).reason).toContain('offline');

    expect(
      (
        await verifier.checkHorizonSupport(
          'https://h',
          async () => new Response('no', { status: 502 }),
        )
      ).reason,
    ).toContain('HTTP 502');

    const badJson = (async () =>
      new Response('<html>', { status: 200 })) as unknown as typeof fetch;
    expect((await verifier.checkHorizonSupport('https://h', badJson)).reason).toContain(
      'valid JSON',
    );

    const cases: [unknown, string][] = [
      [[], 'JSON object'],
      [{}, '_links'],
      [{ _links: [] }, '_links'],
      [{ _links: {} }, 'does not advertise'],
      [{ _links: { transactions_async: null } }, 'does not advertise'],
      [{ _links: { transactions_async: { href: '' } } }, 'no href'],
      [{ _links: { transactions_async: { href: 123 } } }, 'no href'],
    ];
    for (const [body, reason] of cases) {
      const res = await verifier.checkHorizonSupport('https://h', async () => jsonResponse(body));
      expect(res.supported).toBe(false);
      expect(res.reason).toContain(reason);
    }
  });
});

describe('AsyncTxSubmissionVerifier.decodeResultXdr', () => {
  const verifier = new AsyncTxSubmissionVerifier();

  it('decodes txSuccess with per-operation results', () => {
    const decoded = verifier.decodeResultXdr(
      resultXdr(xdr.TransactionResultResult.txSuccess([paymentSuccess, paymentUnderfunded])),
    );
    expect(decoded).toMatchObject({
      code: 'txSuccess',
      humanCode: 'tx_success',
      successful: true,
      feeCharged: '100',
      operationResults: [
        {
          index: 0,
          code: 'opInner',
          detail: 'paymentSuccess',
          message: 'operation 0: payment_success',
        },
        {
          index: 1,
          code: 'opInner',
          detail: 'paymentUnderfunded',
          message: 'operation 1: payment_underfunded',
        },
      ],
    });
    expect(decoded.summary).toContain('operation 0: payment_success');
  });

  it('decodes non-inner operation result codes', () => {
    const decoded = verifier.decodeResultXdr(
      resultXdr(xdr.TransactionResultResult.txFailed([xdr.OperationResult.opBadAuth()])),
    );
    expect(decoded.successful).toBe(false);
    expect(decoded.operationResults[0]).toMatchObject({
      code: 'opBadAuth',
      message: 'operation 0: op_bad_auth',
    });
    expect(decoded.operationResults[0]?.detail).toBeUndefined();
  });

  it('decodes fee-bump success with inner transaction operations', () => {
    const pair = new xdr.InnerTransactionResultPair({
      transactionHash: Buffer.alloc(32, 1),
      result: innerResultXdr(xdr.InnerTransactionResultResult.txSuccess([paymentSuccess])),
    });
    const decoded = verifier.decodeResultXdr(
      resultXdr(xdr.TransactionResultResult.txFeeBumpInnerSuccess(pair)),
    );
    expect(decoded.successful).toBe(true);
    expect(decoded.inner).toMatchObject({
      code: 'txSuccess',
      successful: true,
      operationResults: [expect.objectContaining({ code: 'opInner' })],
    });
    expect(decoded.summary).toContain('inner transaction tx_success');
  });

  it('decodes fee-bump inner failure', () => {
    const pair = new xdr.InnerTransactionResultPair({
      transactionHash: Buffer.alloc(32, 2),
      result: innerResultXdr(xdr.InnerTransactionResultResult.txFailed([paymentUnderfunded])),
    });
    const decoded = verifier.decodeResultXdr(
      resultXdr(xdr.TransactionResultResult.txFeeBumpInnerFailed(pair)),
    );
    expect(decoded.successful).toBe(false);
    expect(decoded.inner?.successful).toBe(false);
    expect(decoded.inner?.operationResults[0]?.detail).toBe('paymentUnderfunded');
  });

  it('decodes fee-bump inner error without operations', () => {
    const pair = new xdr.InnerTransactionResultPair({
      transactionHash: Buffer.alloc(32, 3),
      result: innerResultXdr(xdr.InnerTransactionResultResult.txBadSeq()),
    });
    const decoded = verifier.decodeResultXdr(
      resultXdr(xdr.TransactionResultResult.txFeeBumpInnerSuccess(pair)),
    );
    expect(decoded.inner?.code).toBe('txBadSeq');
    expect(decoded.summary).not.toContain('(');
  });

  it('rejects malformed result XDR', () => {
    expect(() => verifier.decodeResultXdr('bad-xdr')).toThrow('Invalid TransactionResult XDR');
  });
});

describe('AsyncTxSubmissionVerifier.interpretSubmission', () => {
  const verifier = new AsyncTxSubmissionVerifier();

  it('handles PENDING, DUPLICATE, TRY_AGAIN_LATER and ERROR', () => {
    const pending = verifier.interpretSubmission({ status: 'PENDING', hash: HASH });
    expect(pending).toMatchObject({
      action: 'poll',
      shouldResubmit: false,
      shouldPoll: true,
      hash: HASH,
    });

    const duplicate = verifier.interpretSubmission({ status: 'DUPLICATE', hash: HASH });
    expect(duplicate).toMatchObject({
      action: 'already-submitted',
      shouldResubmit: false,
      shouldPoll: true,
    });

    const retry = verifier.interpretSubmission({ status: 'TRY_AGAIN_LATER' }, { backoffMs: 250 });
    expect(retry).toMatchObject({
      action: 'retry-backoff',
      shouldResubmit: true,
      shouldPoll: false,
      backoffMs: 250,
    });

    const plainError = verifier.interpretSubmission({ status: 'ERROR', detail: 'bad tx' });
    expect(plainError).toMatchObject({ action: 'fix-error', shouldPoll: false });
    expect(plainError.message).toContain('bad tx');
    expect(verifier.interpretSubmission({ status: 'ERROR' }).message).not.toContain(':');
  });

  it('decodes error_result_xdr on ERROR responses', () => {
    const decoded = verifier.interpretSubmission({
      status: 'ERROR',
      error_result_xdr: resultXdr(xdr.TransactionResultResult.txBadSeq()),
    });
    expect(decoded.action).toBe('fix-error');
    expect(decoded.decodedResult?.code).toBe('txBadSeq');
    expect(decoded.message).toContain('tx_bad_seq');
  });

  it('rejects unknown statuses', () => {
    expect(() => verifier.interpretSubmission({ status: 'NOPE' as never })).toThrow(
      'Unknown /transactions_async status',
    );
  });
});

describe('AsyncTxSubmissionVerifier.submitAsync', () => {
  it('submits the envelope form body and interprets the response', async () => {
    const calls: { url: string; init?: RequestInit }[] = [];
    const fetchImpl = (async (url: string | URL | Request, init?: RequestInit) => {
      calls.push({ url: url.toString(), init });
      return jsonResponse({ status: 'PENDING', hash: HASH });
    }) as unknown as typeof fetch;
    const verifier = new AsyncTxSubmissionVerifier();
    const result = await verifier.submitAsync('https://horizon.example/', 'AAAA', {
      fetchImpl,
    });
    expect(result.httpStatus).toBe(200);
    expect(result.decision.action).toBe('poll');
    expect(calls[0]?.url).toBe('https://horizon.example/transactions_async');
    expect(String(calls[0]?.init?.body)).toContain('tx=AAAA');
  });

  it('uses an explicit hash fallback and preserves optional fields', async () => {
    const verifier = new AsyncTxSubmissionVerifier();
    const fallback = await verifier.submitAsync('https://h', 'tx', {
      hash: HASH,
      fetchImpl: (async () =>
        jsonResponse({ status: 'DUPLICATE', detail: 'known' })) as unknown as typeof fetch,
    });
    expect(fallback.response).toEqual({ status: 'DUPLICATE', hash: HASH, detail: 'known' });

    const withError = await verifier.submitAsync('https://h', 'tx', {
      fetchImpl: (async () =>
        jsonResponse({
          status: 'ERROR',
          error_result_xdr: resultXdr(xdr.TransactionResultResult.txBadSeq()),
        })) as unknown as typeof fetch,
    });
    expect(withError.decision.action).toBe('fix-error');
  });

  it('throws on non-OK responses and responses without status', async () => {
    const verifier = new AsyncTxSubmissionVerifier();
    await expect(
      verifier.submitAsync('https://h', 'tx', {
        fetchImpl: (async () => new Response('no', { status: 503 })) as unknown as typeof fetch,
      }),
    ).rejects.toThrow('HTTP 503');
    await expect(
      verifier.submitAsync('https://h', 'tx', {
        fetchImpl: (async () => jsonResponse({ hash: HASH })) as unknown as typeof fetch,
      }),
    ).rejects.toThrow('missing status');
  });
});

describe('AsyncTxSubmissionVerifier.pollTransaction', () => {
  const verifier = new AsyncTxSubmissionVerifier();

  it('polls through a transient 404 to a confirmed transaction', async () => {
    const simulator = new MockHorizonAsyncSimulator({
      hash: HASH,
      polls: {
        [HASH]: [
          { httpStatus: 404 },
          {
            httpStatus: 200,
            body: {
              successful: true,
              ledger: 42,
              result_xdr: resultXdr(xdr.TransactionResultResult.txSuccess([paymentSuccess])),
            },
          },
        ],
      },
    });
    const outcome = await verifier.pollTransaction(HASH, {
      horizonUrl: 'https://horizon.mock',
      fetchImpl: simulator.fetch,
      now: simulator.now,
      sleep: simulator.sleep,
      maxTime: simulator.now() + 10,
      pollIntervalMs: 1000,
    });
    expect(outcome.state).toBe('CONFIRMED');
    expect(outcome.polls).toBe(2);
    expect(outcome.ledger).toBe(42);
    expect(outcome.result?.successful).toBe(true);
  });

  it('reports a confirmed but failed transaction', async () => {
    const outcome = await verifier.pollTransaction(HASH, {
      horizonUrl: 'https://horizon.mock',
      fetchImpl: (async () =>
        jsonResponse({ successful: false, ledger: 9 })) as unknown as typeof fetch,
      maxPolls: 1,
    });
    expect(outcome.state).toBe('FAILED');
    expect(outcome.message).toContain('failed');
  });

  it('times out at timeBounds.maxTime before polling', async () => {
    let calls = 0;
    const outcome = await verifier.pollTransaction(HASH, {
      horizonUrl: 'https://h',
      fetchImpl: (async () => {
        calls++;
        return jsonResponse({ successful: true });
      }) as unknown as typeof fetch,
      now: () => 100,
      maxTime: 100,
    });
    expect(outcome.state).toBe('TIMEOUT');
    expect(outcome.polls).toBe(0);
    expect(calls).toBe(0);
  });

  it('times out after maxPolls of transient 404s', async () => {
    let calls = 0;
    const outcome = await verifier.pollTransaction(HASH, {
      horizonUrl: 'https://h',
      fetchImpl: (async () => {
        calls++;
        return new Response('missing', { status: 404 });
      }) as unknown as typeof fetch,
      maxPolls: 2,
      sleep: async () => {},
    });
    expect(outcome.state).toBe('TIMEOUT');
    expect(outcome.polls).toBe(2);
    expect(calls).toBe(2);
  });

  it('times out when the poll loop is exhausted', async () => {
    // With maxPolls=0 the loop never runs and falls through to the final timeout.
    const outcome = await verifier.pollTransaction(HASH, {
      horizonUrl: 'https://h',
      maxPolls: 0,
      fetchImpl: (async () => new Response()) as unknown as typeof fetch,
    });
    expect(outcome.state).toBe('TIMEOUT');
    expect(outcome.polls).toBe(0);
  });

  it('returns ERROR for fetch failures, HTTP errors, bad JSON and missing successful', async () => {
    const failure = await verifier.pollTransaction(HASH, {
      horizonUrl: 'https://h',
      fetchImpl: (async () => {
        throw new Error('network down');
      }) as unknown as typeof fetch,
    });
    expect(failure.state).toBe('ERROR');
    expect(failure.message).toContain('network down');

    const httpError = await verifier.pollTransaction(HASH, {
      horizonUrl: 'https://h',
      fetchImpl: (async () => new Response('no', { status: 500 })) as unknown as typeof fetch,
    });
    expect(httpError.state).toBe('ERROR');
    expect(httpError.message).toContain('HTTP 500');

    const badJson = await verifier.pollTransaction(HASH, {
      horizonUrl: 'https://h',
      fetchImpl: (async () => new Response('<html>')) as unknown as typeof fetch,
    });
    expect(badJson.state).toBe('ERROR');
    expect(badJson.message).toContain('valid JSON');

    const missing = await verifier.pollTransaction(HASH, {
      horizonUrl: 'https://h',
      fetchImpl: (async () => jsonResponse({ ledger: 1 })) as unknown as typeof fetch,
    });
    expect(missing.state).toBe('ERROR');
    expect(missing.message).toContain('missing boolean successful');
  });
});

describe('MockHorizonAsyncSimulator', () => {
  it('serves root, queued submissions, queued polls and clock advancement', async () => {
    const simulator = new MockHorizonAsyncSimulator({
      hash: HASH,
      submissions: [{ status: 'TRY_AGAIN_LATER' }, { status: 'PENDING', hash: HASH }],
      polls: {
        [HASH]: [
          { httpStatus: 404 },
          { httpStatus: 200, body: { successful: true }, advanceSeconds: 3 },
        ],
      },
    });
    const verifier = new AsyncTxSubmissionVerifier();

    const support = await verifier.checkHorizonSupport('https://mock.local', simulator.fetch);
    expect(support.supported).toBe(true);

    const first = await verifier.submitAsync('https://mock.local', 'tx', {
      fetchImpl: simulator.fetch,
    });
    expect(first.decision.action).toBe('retry-backoff');
    const second = await verifier.submitAsync('https://mock.local', 'tx', {
      fetchImpl: simulator.fetch,
    });
    expect(second.decision.action).toBe('poll');
    expect(simulator.submitCalls).toBe(2);

    const outcome = await verifier.pollTransaction(HASH, {
      horizonUrl: 'https://mock.local',
      fetchImpl: simulator.fetch,
      now: simulator.now,
      sleep: simulator.sleep,
      pollIntervalMs: 1000,
    });
    expect(outcome.state).toBe('CONFIRMED');
    expect(simulator.pollCalls).toBe(2);
    expect(simulator.now()).toBeGreaterThan(1_700_000_000);
  });

  it('supports default root, default submission and default poll fallbacks', async () => {
    const simulator = new MockHorizonAsyncSimulator();
    const verifier = new AsyncTxSubmissionVerifier();
    const support = await verifier.checkHorizonSupport('https://mock.local', simulator.fetch);
    expect(support.supported).toBe(true);
    const submitted = await verifier.submitAsync('https://mock.local', 'tx', {
      fetchImpl: simulator.fetch,
    });
    expect(submitted.response.status).toBe('PENDING');
    const unknownPoll = await verifier.pollTransaction('unknown', {
      horizonUrl: 'https://mock.local',
      fetchImpl: simulator.fetch,
      maxPolls: 1,
    });
    expect(unknownPoll.state).toBe('TIMEOUT');
  });

  it('simulates HTTP failures, thrown errors and missing async HAL links', async () => {
    const simulator = new MockHorizonAsyncSimulator({
      hash: HASH,
      root: { _links: {} },
      submissions: [{ status: 'ERROR', httpStatus: 500 }],
      polls: {
        [HASH]: [
          { throwError: 'socket reset' },
          { httpStatus: 503 },
          { httpStatus: 200, body: { successful: false } },
        ],
      },
    });
    const verifier = new AsyncTxSubmissionVerifier();
    expect(
      (await verifier.checkHorizonSupport('https://mock.local', simulator.fetch)).supported,
    ).toBe(false);
    await expect(
      verifier.submitAsync('https://mock.local', 'tx', { fetchImpl: simulator.fetch }),
    ).rejects.toThrow('HTTP 500');

    const thrown = await verifier.pollTransaction(HASH, {
      horizonUrl: 'https://mock.local',
      fetchImpl: simulator.fetch,
    });
    expect(thrown.state).toBe('ERROR');
    const http = await verifier.pollTransaction(HASH, {
      horizonUrl: 'https://mock.local',
      fetchImpl: simulator.fetch,
    });
    expect(http.state).toBe('ERROR');
    const failed = await verifier.pollTransaction(HASH, {
      horizonUrl: 'https://mock.local',
      fetchImpl: simulator.fetch,
    });
    expect(failed.state).toBe('FAILED');

    const errorStep = new MockHorizonAsyncSimulator({
      hash: HASH,
      submissions: [
        {
          status: 'ERROR',
          error_result_xdr: resultXdr(xdr.TransactionResultResult.txBadSeq()),
        },
      ],
    });
    const errorSubmit = await verifier.submitAsync('https://mock.local', 'tx', {
      fetchImpl: errorStep.fetch,
    });
    expect(errorSubmit.decision.action).toBe('fix-error');

    const noSteps = new MockHorizonAsyncSimulator({
      hash: HASH,
      submissions: [],
      polls: {},
    });
    const submitted = await verifier.submitAsync('https://mock.local', 'tx', {
      fetchImpl: noSteps.fetch,
    });
    expect(submitted.response.status).toBe('PENDING');
  });

  it('simulates root fetch and request object inputs', async () => {
    const simulator = new MockHorizonAsyncSimulator();
    const response = await simulator.fetch(new Request('https://mock.local/'));
    expect(response.status).toBe(200);
    const post = await simulator.fetch('https://mock.local/transactions_async', {
      method: 'POST',
    });
    expect(post.status).toBe(200);
  });
});

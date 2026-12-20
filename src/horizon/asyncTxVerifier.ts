/**
 * Horizon v2.30+ `POST /transactions_async` submission state machine,
 * status-polling lifecycle helper, result-XDR decoder and deterministic mock
 * Horizon simulator.
 */
import { xdr } from '@stellar/stellar-base';

function stripTrailingSlashes(value: string): string {
  let end = value.length;
  while (end > 0 && value[end - 1] === '/') end--;
  return value.slice(0, end);
}

export type AsyncSubmissionStatus = 'PENDING' | 'DUPLICATE' | 'TRY_AGAIN_LATER' | 'ERROR';

export interface AsyncSubmissionResponse {
  status: AsyncSubmissionStatus;
  hash?: string;
  error_result_xdr?: string;
  detail?: string;
}

export type SubmissionAction = 'poll' | 'already-submitted' | 'retry-backoff' | 'fix-error';

export interface SubmissionDecision {
  action: SubmissionAction;
  shouldResubmit: boolean;
  shouldPoll: boolean;
  backoffMs: number;
  hash?: string;
  message: string;
  decodedResult?: DecodedTransactionResult;
}

export interface DecodedOperationResult {
  index: number;
  code: string;
  detail?: string;
  message: string;
}

export interface DecodedTransactionResult {
  feeCharged: string;
  code: string;
  humanCode: string;
  successful: boolean;
  operationResults: DecodedOperationResult[];
  inner?: {
    code: string;
    humanCode: string;
    successful: boolean;
    operationResults: DecodedOperationResult[];
  };
  summary: string;
}

export interface HorizonAsyncSupport {
  supported: boolean;
  href?: string;
  reason?: string;
}

export type PollState = 'CONFIRMED' | 'FAILED' | 'TIMEOUT' | 'ERROR';

export interface PollOutcome {
  state: PollState;
  hash: string;
  polls: number;
  successful?: boolean;
  ledger?: number;
  result?: DecodedTransactionResult;
  message: string;
}

export interface PollOptions {
  horizonUrl: string;
  fetchImpl?: typeof fetch;
  /** Unix seconds from inner/outer timeBounds.maxTime. */
  maxTime?: string | number;
  /** Current unix time in seconds (injectable for deterministic tests). */
  now?: () => number;
  sleep?: (ms: number) => Promise<void>;
  pollIntervalMs?: number;
  maxPolls?: number;
}

export interface SubmitOptions {
  fetchImpl?: typeof fetch;
  hash?: string;
}

function humanizeCode(code: string): string {
  return code.replace(/([a-z0-9])([A-Z])/g, '$1_$2').toLowerCase();
}

function decodeOpResults(results: xdr.OperationResult[] | undefined): DecodedOperationResult[] {
  if (!Array.isArray(results)) return [];
  return results.map((op, index) => {
    const code = op.switch().name;
    if (code === 'opInner') {
      const tr = op.tr();
      const inner = tr.value() as { switch: () => { name: string } };
      const detail = inner.switch().name;
      return {
        index,
        code,
        detail,
        message: `operation ${index}: ${humanizeCode(detail)}`,
      };
    }
    return {
      index,
      code,
      message: `operation ${index}: ${humanizeCode(code)}`,
    };
  });
}

function operationListOf(
  result: xdr.TransactionResultResult | xdr.InnerTransactionResultResult,
): xdr.OperationResult[] | undefined {
  const value = result.value();
  return Array.isArray(value) ? (value as xdr.OperationResult[]) : undefined;
}

function isSuccessCode(code: string): boolean {
  return code === 'txSuccess' || code === 'txFeeBumpInnerSuccess';
}

export class AsyncTxSubmissionVerifier {
  /** Checks that a Horizon root advertises the `/transactions_async` link. */
  async checkHorizonSupport(
    horizonUrl: string,
    fetchImpl: typeof fetch = fetch,
  ): Promise<HorizonAsyncSupport> {
    const rootUrl = stripTrailingSlashes(horizonUrl);
    let response: Response;
    try {
      response = await fetchImpl(rootUrl);
    } catch (error) {
      return {
        supported: false,
        reason: `Could not reach Horizon root: ${error instanceof Error ? error.message : String(error)}`,
      };
    }
    if (!response.ok) {
      return { supported: false, reason: `Horizon root returned HTTP ${response.status}` };
    }
    let body: unknown;
    try {
      body = await response.json();
    } catch {
      return { supported: false, reason: 'Horizon root did not return valid JSON' };
    }
    if (typeof body !== 'object' || body === null || Array.isArray(body)) {
      return { supported: false, reason: 'Horizon root is not a JSON object' };
    }
    const links = (body as { _links?: unknown })._links;
    if (typeof links !== 'object' || links === null || Array.isArray(links)) {
      return { supported: false, reason: 'Horizon root has no HAL _links object' };
    }
    const asyncLink = (links as { transactions_async?: unknown }).transactions_async;
    if (typeof asyncLink !== 'object' || asyncLink === null || Array.isArray(asyncLink)) {
      return {
        supported: false,
        reason: 'Horizon root does not advertise _links.transactions_async',
      };
    }
    const href = (asyncLink as { href?: unknown }).href;
    if (typeof href !== 'string' || href.trim() === '') {
      return {
        supported: false,
        reason: 'Horizon _links.transactions_async has no href',
      };
    }
    return { supported: true, href };
  }

  /** Decodes a base64 Stellar `TransactionResult` into readable diagnostics. */
  decodeResultXdr(resultXdr: string): DecodedTransactionResult {
    let result: xdr.TransactionResult;
    try {
      result = xdr.TransactionResult.fromXDR(resultXdr, 'base64');
    } catch (error) {
      throw new Error(
        `Invalid TransactionResult XDR: ${error instanceof Error ? error.message : String(error)}`,
        { cause: error },
      );
    }

    const union = result.result();
    const code = union.switch().name;
    const humanCode = humanizeCode(code);
    const successful = isSuccessCode(code);
    const operationResults = decodeOpResults(operationListOf(union));

    let inner: DecodedTransactionResult['inner'];
    if (code === 'txFeeBumpInnerSuccess' || code === 'txFeeBumpInnerFailed') {
      const pair = union.innerResultPair();
      const innerResult = pair.result();
      const innerUnion = innerResult.result();
      const innerCode = innerUnion.switch().name;
      const innerHuman = humanizeCode(innerCode);
      const innerOps = decodeOpResults(operationListOf(innerUnion));
      const innerSuccessful = innerCode === 'txSuccess';
      inner = {
        code: innerCode,
        humanCode: innerHuman,
        successful: innerSuccessful,
        operationResults: innerOps,
      };
      const opsText =
        innerOps.length > 0 ? ` (${innerOps.map((op) => op.message).join(', ')})` : '';
      return {
        feeCharged: result.feeCharged().toString(),
        code,
        humanCode,
        successful,
        operationResults,
        inner,
        summary: `Fee-bump transaction ${humanCode}; inner transaction ${innerHuman}${opsText}`,
      };
    }

    const opsText =
      operationResults.length > 0
        ? ` (${operationResults.map((op) => op.message).join(', ')})`
        : '';
    return {
      feeCharged: result.feeCharged().toString(),
      code,
      humanCode,
      successful,
      operationResults,
      summary: `Transaction ${humanCode}${opsText}`,
    };
  }

  /** Pure transition function for a `POST /transactions_async` response. */
  interpretSubmission(
    response: AsyncSubmissionResponse,
    options: { backoffMs?: number } = {},
  ): SubmissionDecision {
    const backoffMs = options.backoffMs ?? 1000;
    switch (response.status) {
      case 'PENDING':
        return {
          action: 'poll',
          shouldResubmit: false,
          shouldPoll: true,
          backoffMs: 0,
          ...(response.hash !== undefined ? { hash: response.hash } : {}),
          message:
            'Transaction accepted as PENDING; poll GET /transactions/{hash} until confirmed.',
        };
      case 'DUPLICATE':
        return {
          action: 'already-submitted',
          shouldResubmit: false,
          shouldPoll: true,
          backoffMs: 0,
          ...(response.hash !== undefined ? { hash: response.hash } : {}),
          message:
            'Transaction is already known to Horizon (DUPLICATE); do not submit it again, poll its status instead.',
        };
      case 'TRY_AGAIN_LATER':
        return {
          action: 'retry-backoff',
          shouldResubmit: true,
          shouldPoll: false,
          backoffMs,
          ...(response.hash !== undefined ? { hash: response.hash } : {}),
          message: `Horizon asked the client to retry later (TRY_AGAIN_LATER); back off ${backoffMs} ms before resubmitting.`,
        };
      case 'ERROR': {
        const decodedResult =
          response.error_result_xdr !== undefined
            ? this.decodeResultXdr(response.error_result_xdr)
            : undefined;
        return {
          action: 'fix-error',
          shouldResubmit: false,
          shouldPoll: false,
          backoffMs: 0,
          ...(decodedResult !== undefined ? { decodedResult } : {}),
          message:
            decodedResult !== undefined
              ? `Horizon rejected the transaction: ${decodedResult.summary}`
              : `Horizon rejected the transaction with ERROR${response.detail ? `: ${response.detail}` : ''}.`,
        };
      }
      default: {
        const unknownStatus: never = response.status;
        throw new Error(`Unknown /transactions_async status: ${String(unknownStatus)}`);
      }
    }
  }

  /** Submits one signed envelope and transparently interprets the response. */
  async submitAsync(
    horizonUrl: string,
    transactionXdr: string,
    options: SubmitOptions = {},
  ): Promise<{
    httpStatus: number;
    response: AsyncSubmissionResponse;
    decision: SubmissionDecision;
  }> {
    const fetchImpl = options.fetchImpl ?? fetch;
    const url = `${stripTrailingSlashes(horizonUrl)}/transactions_async`;
    const body = new URLSearchParams({ tx: transactionXdr });
    const httpResponse = await fetchImpl(url, {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: body.toString(),
    });
    if (!httpResponse.ok) {
      throw new Error(`POST /transactions_async returned HTTP ${httpResponse.status}.`);
    }
    const parsed = (await httpResponse.json()) as Partial<AsyncSubmissionResponse>;
    if (typeof parsed.status !== 'string') {
      throw new Error('POST /transactions_async response is missing status.');
    }
    const response: AsyncSubmissionResponse = {
      status: parsed.status as AsyncSubmissionStatus,
      ...(parsed.hash !== undefined
        ? { hash: parsed.hash }
        : options.hash !== undefined
          ? { hash: options.hash }
          : {}),
      ...(parsed.error_result_xdr !== undefined
        ? { error_result_xdr: parsed.error_result_xdr }
        : {}),
      ...(parsed.detail !== undefined ? { detail: parsed.detail } : {}),
    };
    return {
      httpStatus: httpResponse.status,
      response,
      decision: this.interpretSubmission(response),
    };
  }

  /**
   * Polls `GET /transactions/{hash}` through transient 404s until a confirmed
   * success/failure or until `timeBounds.maxTime` is reached.
   */
  async pollTransaction(hash: string, options: PollOptions): Promise<PollOutcome> {
    const fetchImpl = options.fetchImpl ?? fetch;
    const now = options.now ?? (() => Math.floor(Date.now() / 1000));
    const sleep =
      options.sleep ?? ((ms: number) => new Promise<void>((resolve) => setTimeout(resolve, ms)));
    const interval = options.pollIntervalMs ?? 1000;
    const maxPolls = options.maxPolls ?? 10;
    const maxTime = options.maxTime === undefined ? undefined : Number(options.maxTime);
    const url = `${stripTrailingSlashes(options.horizonUrl)}/transactions/${encodeURIComponent(hash)}`;

    for (let polls = 1; polls <= maxPolls; polls++) {
      if (maxTime !== undefined && now() >= maxTime) {
        return {
          state: 'TIMEOUT',
          hash,
          polls: polls - 1,
          message: `Transaction ${hash} was not confirmed before timeBounds.maxTime=${maxTime}.`,
        };
      }

      let response: Response;
      try {
        response = await fetchImpl(url);
      } catch (error) {
        return {
          state: 'ERROR',
          hash,
          polls,
          message: `Polling ${hash} failed: ${error instanceof Error ? error.message : String(error)}`,
        };
      }

      if (response.status === 404) {
        if (polls === maxPolls) {
          return {
            state: 'TIMEOUT',
            hash,
            polls,
            message: `Transaction ${hash} remained a transient 404 after ${polls} poll(s).`,
          };
        }
        await sleep(interval);
        continue;
      }

      if (!response.ok) {
        return {
          state: 'ERROR',
          hash,
          polls,
          message: `GET /transactions/${hash} returned HTTP ${response.status}.`,
        };
      }

      let body: Record<string, unknown>;
      try {
        body = (await response.json()) as Record<string, unknown>;
      } catch {
        return {
          state: 'ERROR',
          hash,
          polls,
          message: `GET /transactions/${hash} did not return valid JSON.`,
        };
      }
      if (typeof body.successful !== 'boolean') {
        return {
          state: 'ERROR',
          hash,
          polls,
          message: `GET /transactions/${hash} response is missing boolean successful.`,
        };
      }
      const result =
        typeof body.result_xdr === 'string' ? this.decodeResultXdr(body.result_xdr) : undefined;
      const ledger = typeof body.ledger === 'number' ? body.ledger : undefined;
      return {
        state: body.successful ? 'CONFIRMED' : 'FAILED',
        hash,
        polls,
        successful: body.successful,
        ...(ledger !== undefined ? { ledger } : {}),
        ...(result !== undefined ? { result } : {}),
        message: body.successful
          ? `Transaction ${hash} confirmed successfully.`
          : `Transaction ${hash} was included in the ledger but failed.`,
      };
    }

    return {
      state: 'TIMEOUT',
      hash,
      polls: maxPolls,
      message: `Transaction ${hash} was not confirmed within ${maxPolls} poll(s).`,
    };
  }
}

export interface MockSubmissionStep {
  status: AsyncSubmissionStatus;
  hash?: string;
  error_result_xdr?: string;
  httpStatus?: number;
}

export interface MockPollStep {
  httpStatus?: number;
  body?: Record<string, unknown>;
  throwError?: string;
  advanceSeconds?: number;
}

export interface MockHorizonOptions {
  hash?: string;
  root?: Record<string, unknown>;
  submissions?: MockSubmissionStep[];
  polls?: Record<string, MockPollStep[]>;
  startTime?: number;
}

/**
 * Deterministic in-memory Horizon simulator for testing anchor retry logic.
 * Pass `simulator.fetch` as `fetchImpl` to the verifier.
 */
export class MockHorizonAsyncSimulator {
  readonly fetch: typeof fetch;
  readonly now: () => number;
  readonly sleep: (ms: number) => Promise<void>;
  submitCalls = 0;
  pollCalls = 0;
  private clock: number;
  private submitIndex = 0;
  private pollIndices = new Map<string, number>();
  private readonly hash: string;
  private readonly root: Record<string, unknown>;
  private readonly submissions: MockSubmissionStep[];
  private readonly polls: Record<string, MockPollStep[]>;

  constructor(options: MockHorizonOptions = {}) {
    this.hash = options.hash ?? 'a'.repeat(64);
    this.clock = options.startTime ?? 1_700_000_000;
    this.root = options.root ?? {
      _links: {
        transactions_async: { href: 'https://horizon.mock/transactions_async' },
      },
    };
    this.submissions = options.submissions ?? [{ status: 'PENDING', hash: this.hash }];
    this.polls = options.polls ?? {
      [this.hash]: [{ httpStatus: 200, body: { successful: true, ledger: 1 } }],
    };
    this.now = () => this.clock;
    this.sleep = async (ms: number) => {
      this.clock += ms / 1000;
    };
    this.fetch = (async (input: string | URL | Request, init?: RequestInit) => {
      const url = new URL(input instanceof Request ? input.url : input.toString());
      if (url.pathname.endsWith('/transactions_async')) {
        this.submitCalls++;
        const step = this.submissions[Math.min(this.submitIndex, this.submissions.length - 1)] ?? {
          status: 'PENDING',
          hash: this.hash,
        };
        this.submitIndex++;
        const status = step.httpStatus ?? 200;
        if (status < 200 || status >= 300) {
          return new Response('Mock error', { status });
        }
        return new Response(
          JSON.stringify({
            status: step.status,
            ...(step.hash !== undefined ? { hash: step.hash } : {}),
            ...(step.error_result_xdr !== undefined
              ? { error_result_xdr: step.error_result_xdr }
              : {}),
          }),
          { status: 200, headers: { 'content-type': 'application/json' } },
        );
      }
      if (url.pathname.includes('/transactions/')) {
        this.pollCalls++;
        const txHash = decodeURIComponent(url.pathname.split('/transactions/')[1] ?? '');
        const list = this.polls[txHash] ?? [];
        const index = this.pollIndices.get(txHash) ?? 0;
        const step =
          list[Math.min(index, Math.max(list.length - 1, 0))] ??
          ({ httpStatus: 404 } satisfies MockPollStep);
        this.pollIndices.set(txHash, index + 1);
        if (step.advanceSeconds !== undefined) this.clock += step.advanceSeconds;
        if (step.throwError !== undefined) throw new Error(step.throwError);
        const status = step.httpStatus ?? 200;
        if (status === 404) return new Response('Not Found', { status });
        if (status < 200 || status >= 300) return new Response('Mock error', { status });
        return new Response(JSON.stringify(step.body ?? { successful: true, ledger: 1 }), {
          status: 200,
          headers: { 'content-type': 'application/json' },
        });
      }
      void init;
      return new Response(JSON.stringify(this.root), {
        status: 200,
        headers: { 'content-type': 'application/json' },
      });
    }) as typeof fetch;
  }
}

/**
 * Soroban cross-contract flash-loan callback invariant verifier.
 *
 * A flash-loan lender sends tokens to a receiver contract, calls the
 * receiver's callback, and must end the invocation holding at least what it
 * started with plus the fee. Pools are drained in a single ledger when the
 * lender skips that post-callback check, rounds the fee down to zero for tiny
 * borrows, lets the callback borrow again from the same vault, or lets the
 * borrower move the lender's tokens with the lender's own authority.
 *
 * Input is a simulated transaction trace as an ordered event list. Each event
 * is either a simple frame (`fn_call`, `fn_return`, `transfer`) or a Soroban
 * RPC `DiagnosticEvent` in its JSON form (`xdrFormat: "json"`), where
 * `fn_call` / `fn_return` diagnostic events give the call stack and SEP-41
 * `transfer` contract events (topics `["transfer", from, to, asset?]`, data an
 * `i128` amount or, after CAP-0067, a map with an `amount` field) give the
 * token movements. Events marked `in_successful_contract_call: false` were
 * rolled back and are ignored. All balances are `BigInt` (Soroban `i128`).
 */
import { StrKey } from '@stellar/stellar-base';
import type { Diagnostic } from '../types.js';

export const FLASHLOAN_UNDERPAID_RULE = 'soroban/flashloan-underpaid';
export const FLASHLOAN_FEE_FLOOR_ROUNDING_RULE = 'soroban/flashloan-fee-floor-rounding';
export const FLASHLOAN_RECURSIVE_RULE = 'soroban/flashloan-recursive-callback';
export const FLASHLOAN_CALLBACK_REENTERS_LENDER_RULE = 'soroban/flashloan-callback-reenters-lender';
export const FLASHLOAN_LENDER_AUTH_HIJACK_RULE = 'soroban/flashloan-lender-auth-hijack';
export const FLASHLOAN_UNTRUSTED_RECEIVER_RULE = 'soroban/flashloan-untrusted-receiver';
export const FLASHLOAN_NO_LOAN_RULE = 'soroban/flashloan-not-found';
export const FLASHLOAN_MALFORMED_TRACE_RULE = 'soroban/flashloan-malformed-trace';

export const FLASHLOAN_RULES = [
  FLASHLOAN_UNDERPAID_RULE,
  FLASHLOAN_FEE_FLOOR_ROUNDING_RULE,
  FLASHLOAN_RECURSIVE_RULE,
  FLASHLOAN_CALLBACK_REENTERS_LENDER_RULE,
  FLASHLOAN_LENDER_AUTH_HIJACK_RULE,
  FLASHLOAN_UNTRUSTED_RECEIVER_RULE,
  FLASHLOAN_NO_LOAN_RULE,
  FLASHLOAN_MALFORMED_TRACE_RULE,
] as const;

export const DEFAULT_FLASH_LOAN_FUNCTIONS = ['flash_loan', 'flashloan', 'flash_borrow'];

/**
 * SEP-41 functions and the argument that names the account whose tokens move.
 * A call to one of these inside the callback with the lender in that position
 * spends the lender's balance with the lender's authority.
 */
const TOKEN_SPEND_FROM_ARG: Record<string, number> = {
  transfer: 0,
  approve: 0,
  burn: 0,
  transfer_from: 1,
  burn_from: 1,
};
const TOKEN_FUNCTIONS = new Set([...Object.keys(TOKEN_SPEND_FROM_ARG), 'balance', 'allowance']);

export type TraceEventInput =
  | {
      type: 'fn_call';
      contract: string;
      function: string;
      args?: unknown[];
      inSuccessfulContractCall?: boolean;
    }
  | { type: 'fn_return'; contract: string; function: string; inSuccessfulContractCall?: boolean }
  | {
      type: 'transfer';
      contract: string;
      from: string;
      to: string;
      amount: string;
      inSuccessfulContractCall?: boolean;
    };

export type NormalizedEvent = TraceEventInput & { inSuccessfulContractCall: boolean };

export interface AuthInvocation {
  contract: string;
  function: string;
  args?: unknown[];
  subInvocations?: AuthInvocation[];
}

export interface AuthEntryInput {
  /** Credential address, or `null` for source-account credentials. */
  address: string | null;
  rootInvocation: AuthInvocation;
}

export interface BalanceSnapshot {
  token: string;
  before: string;
  after: string;
}

export interface FlashLoanTrace {
  /** The lender (vault or pool) contract address. */
  lender: string;
  /** Flash-loan fee in basis points. */
  feeBps: number;
  /** Ordered simple frames or Soroban RPC JSON diagnostic events. */
  events: unknown[];
  authEntries?: AuthEntryInput[];
  /** Lender balances around the transaction; otherwise derived from transfer events. */
  balances?: BalanceSnapshot[];
}

export interface FlashLoanVerifierOptions {
  flashLoanFunctions?: string[];
  /** When set, callbacks into any other contract are reported. */
  allowedReceivers?: string[];
}

export interface LoanResult {
  token: string;
  principal: bigint;
  requiredFee: bigint;
  balanceDelta: bigint;
  deficit: bigint;
}

export interface FlashLoanAuditResult {
  compliant: boolean;
  flashLoanCalls: number;
  loans: LoanResult[];
  diagnostics: Diagnostic[];
}

/** Fee rounded up: `ceil(principal * feeBps / 10000)`, so no non-zero borrow is free. */
export function ceilFee(principal: bigint, feeBps: number): bigint {
  if (principal < 0n || !Number.isSafeInteger(feeBps) || feeBps < 0) {
    throw new Error('principal and feeBps must be non-negative (feeBps an integer)');
  }
  return (principal * BigInt(feeBps) + 9_999n) / 10_000n;
}

// ---------------------------------------------------------------------------
// Event normalisation
// ---------------------------------------------------------------------------

const isRecord = (value: unknown): value is Record<string, unknown> =>
  value !== null && typeof value === 'object' && !Array.isArray(value);

/** Reads an `i128` from the stellar-xdr JSON form: a decimal string or `{ hi, lo }`. */
function i128FromJson(value: unknown): bigint | undefined {
  if (typeof value === 'string' || typeof value === 'number') return BigInt(value);
  if (isRecord(value) && value['hi'] !== undefined && value['lo'] !== undefined) {
    return (BigInt(value['hi'] as string) << 64n) + BigInt(value['lo'] as string);
  }
  return undefined;
}

/** Renders a stellar-xdr JSON `ScVal` as a plain string for addresses, symbols and numbers. */
function scValText(value: unknown): unknown {
  if (!isRecord(value)) return value;
  const [kind] = Object.keys(value);
  const inner = value[kind as string];
  switch (kind) {
    case 'address':
    case 'symbol':
    case 'string':
      return inner;
    case 'i128':
    case 'u128':
    case 'i64':
    case 'u64':
    case 'i32':
    case 'u32': {
      const number = i128FromJson(inner);
      return number === undefined ? inner : number.toString();
    }
    default:
      return value;
  }
}

function transferAmount(data: unknown): string {
  if (isRecord(data)) {
    if ('i128' in data) {
      const amount = i128FromJson(data['i128']);
      if (amount !== undefined) return amount.toString();
    }
    if (Array.isArray(data['map'])) {
      for (const entry of data['map'] as unknown[]) {
        if (isRecord(entry) && scValText(entry['key']) === 'amount')
          return transferAmount(entry['val']);
      }
    }
  }
  throw new Error('transfer event data has no i128 amount');
}

function fromRpcJson(raw: Record<string, unknown>): NormalizedEvent | undefined {
  const event = raw['event'];
  const body = isRecord(event) && isRecord(event['body']) ? event['body']['v0'] : undefined;
  if (!isRecord(event) || !isRecord(body) || !Array.isArray(body['topics'])) {
    throw new Error('RPC event has no event.body.v0.topics');
  }
  const ok = raw['in_successful_contract_call'] !== false;
  const topics = body['topics'] as unknown[];
  const data = body['data'];
  const contractId = typeof event['contract_id'] === 'string' ? event['contract_id'] : undefined;
  const name = scValText(topics[0]);

  if (name === 'fn_call') {
    const callee = isRecord(topics[1]) ? topics[1]['bytes'] : undefined;
    if (typeof callee !== 'string' || !/^[0-9a-fA-F]{64}$/.test(callee)) {
      throw new Error('fn_call event has no 32-byte contract id');
    }
    let args: unknown[] = [];
    if (isRecord(data) && Array.isArray(data['vec']))
      args = (data['vec'] as unknown[]).map(scValText);
    else if (isRecord(data) && !('void' in data)) args = [scValText(data)];
    return {
      type: 'fn_call',
      contract: StrKey.encodeContract(Buffer.from(callee, 'hex')),
      function: String(scValText(topics[2])),
      args,
      inSuccessfulContractCall: ok,
    };
  }
  if (name === 'fn_return' && contractId !== undefined) {
    return {
      type: 'fn_return',
      contract: contractId,
      function: String(scValText(topics[1])),
      inSuccessfulContractCall: ok,
    };
  }
  if (name === 'transfer' && contractId !== undefined) {
    const from = scValText(topics[1]);
    const to = scValText(topics[2]);
    if (typeof from !== 'string' || typeof to !== 'string') {
      throw new Error('transfer event needs from and to address topics');
    }
    return {
      type: 'transfer',
      contract: contractId,
      from,
      to,
      amount: transferAmount(data),
      inSuccessfulContractCall: ok,
    };
  }
  return undefined;
}

/** Normalizes one trace event, or returns `undefined` for events irrelevant to flash loans. */
export function normalizeTraceEvent(raw: unknown): NormalizedEvent | undefined {
  if (!isRecord(raw)) throw new Error('trace event is not an object');
  if ('event' in raw) return fromRpcJson(raw);
  const ok = raw['inSuccessfulContractCall'] !== false;
  const text = (key: string): string => {
    const value = raw[key];
    if (typeof value !== 'string' || value === '') {
      throw new Error(`${String(raw['type'])} event needs a string "${key}"`);
    }
    return value;
  };
  switch (raw['type']) {
    case 'fn_call':
      return {
        type: 'fn_call',
        contract: text('contract'),
        function: text('function'),
        args: Array.isArray(raw['args']) ? (raw['args'] as unknown[]) : [],
        inSuccessfulContractCall: ok,
      };
    case 'fn_return':
      return {
        type: 'fn_return',
        contract: text('contract'),
        function: text('function'),
        inSuccessfulContractCall: ok,
      };
    case 'transfer':
      return {
        type: 'transfer',
        contract: text('contract'),
        from: text('from'),
        to: text('to'),
        amount: BigInt(text('amount')).toString(),
        inSuccessfulContractCall: ok,
      };
    default:
      throw new Error(`unknown trace event type ${JSON.stringify(raw['type'])}`);
  }
}

/** Normalizes a whole event list, dropping events irrelevant to flash loans. Throws on bad input. */
export function normalizeTraceEvents(raw: unknown[]): NormalizedEvent[] {
  return raw
    .map((event) => normalizeTraceEvent(event))
    .filter((event): event is NormalizedEvent => event !== undefined);
}

// ---------------------------------------------------------------------------
// Verifier
// ---------------------------------------------------------------------------

interface Frame {
  contract: string;
  function: string;
  isFlashLoan: boolean;
  isCallback: boolean;
}

function authMentions(invocation: AuthInvocation): string[] {
  return [
    `${invocation.contract}.${invocation.function}`,
    ...(invocation.subInvocations ?? []).flatMap(authMentions),
  ];
}

export class FlashLoanInvariantVerifier {
  private readonly flashLoanFunctions: Set<string>;
  private readonly allowedReceivers: Set<string> | undefined;

  constructor(options: FlashLoanVerifierOptions = {}) {
    this.flashLoanFunctions = new Set(options.flashLoanFunctions ?? DEFAULT_FLASH_LOAN_FUNCTIONS);
    this.allowedReceivers =
      options.allowedReceivers === undefined ? undefined : new Set(options.allowedReceivers);
  }

  audit(trace: FlashLoanTrace): FlashLoanAuditResult {
    const lender = trace.lender;
    if (typeof lender !== 'string' || lender === '') throw new Error('trace.lender is required');
    ceilFee(0n, trace.feeBps === undefined ? Number.NaN : trace.feeBps);

    const diagnostics: Diagnostic[] = [];
    const report = (
      rule: string,
      severity: Diagnostic['severity'],
      message: string,
      suggestion: string,
    ): void => {
      diagnostics.push({ rule, severity, category: 'security', message, suggestion });
    };

    const stack: Frame[] = [];
    const principal = new Map<string, bigint>();
    const flow = new Map<string, bigint>();
    let flashLoanCalls = 0;

    trace.events.forEach((raw, index) => {
      let event: NormalizedEvent | undefined;
      try {
        event = normalizeTraceEvent(raw);
      } catch (error) {
        report(
          FLASHLOAN_MALFORMED_TRACE_RULE,
          'error',
          `Trace event ${index} could not be read: ${(error as Error).message}`,
          'Pass the simulateTransaction events unmodified (JSON form) or well-formed fn_call, fn_return and transfer frames.',
        );
        return;
      }
      if (event === undefined || !event.inSuccessfulContractCall) return;

      const inLoan = stack.some((frame) => frame.isFlashLoan);
      const inCallback = stack.some((frame) => frame.isCallback);

      if (event.type === 'fn_call') {
        const isFlashLoan =
          event.contract === lender && this.flashLoanFunctions.has(event.function);
        const parent = stack[stack.length - 1];
        const isCallback =
          parent?.isFlashLoan === true &&
          event.contract !== lender &&
          !TOKEN_FUNCTIONS.has(event.function);
        if (isFlashLoan) {
          flashLoanCalls++;
          if (inLoan) {
            report(
              FLASHLOAN_RECURSIVE_RULE,
              'error',
              `Nested ${event.function} on lender ${lender} at call depth ${stack.length + 1} while a flash loan from the same vault is still open`,
              'Hold a reentrancy lock for the whole borrow-callback-repay cycle and reject nested flash loans on the same vault.',
            );
          }
        } else if (inCallback && event.contract === lender) {
          report(
            FLASHLOAN_CALLBACK_REENTERS_LENDER_RULE,
            'warning',
            `Flash-loan callback re-enters lender function ${event.function} before the loan is repaid`,
            'Block deposit, withdraw and swap entry points while a flash loan is open, or account for them in the invariant.',
          );
        }
        if (inCallback && TOKEN_SPEND_FROM_ARG[event.function] !== undefined) {
          const from = event.args?.[TOKEN_SPEND_FROM_ARG[event.function] as number];
          if (from === lender) {
            report(
              FLASHLOAN_LENDER_AUTH_HIJACK_RULE,
              'error',
              `Callback calls ${event.contract}.${event.function} spending the lender's own balance`,
              'Never approve or authorize the callback receiver for the lender address; repayment must come from the borrower.',
            );
          }
        }
        if (
          isCallback &&
          this.allowedReceivers !== undefined &&
          !this.allowedReceivers.has(event.contract)
        ) {
          report(
            FLASHLOAN_UNTRUSTED_RECEIVER_RULE,
            'warning',
            `Flash-loan callback goes to ${event.contract}, which is not an allowed receiver`,
            'Restrict flash-loan receivers or require the receiver to authorize the borrow itself.',
          );
        }
        stack.push({ contract: event.contract, function: event.function, isFlashLoan, isCallback });
        return;
      }

      if (event.type === 'fn_return') {
        const top = stack[stack.length - 1];
        if (
          top === undefined ||
          top.contract !== event.contract ||
          top.function !== event.function
        ) {
          report(
            FLASHLOAN_MALFORMED_TRACE_RULE,
            'error',
            `fn_return for ${event.function} at event ${index} does not match the open call`,
            'Pass the complete, ordered diagnostic event stream from the simulation.',
          );
          return;
        }
        stack.pop();
        return;
      }

      if (!inLoan) return;
      const amount = BigInt(event.amount);
      if (event.from === lender) {
        principal.set(event.contract, (principal.get(event.contract) ?? 0n) + amount);
        flow.set(event.contract, (flow.get(event.contract) ?? 0n) - amount);
      }
      if (event.to === lender) flow.set(event.contract, (flow.get(event.contract) ?? 0n) + amount);
    });

    if (stack.length > 0) {
      report(
        FLASHLOAN_MALFORMED_TRACE_RULE,
        'error',
        `Trace ends with ${stack.length} call(s) still open (${stack.map((f) => f.function).join(' > ')})`,
        'Pass the complete diagnostic event stream; a truncated trace cannot prove repayment.',
      );
    }

    for (const entry of trace.authEntries ?? []) {
      if (entry.address === lender) {
        report(
          FLASHLOAN_LENDER_AUTH_HIJACK_RULE,
          'error',
          `Authorization entry signed for the lender address covers ${authMentions(entry.rootInvocation).join(', ')}`,
          'The lender must authorize its own transfers with authorize_as_current_contract; an external signature for its address lets the borrower act as the vault.',
        );
      }
    }

    if (flashLoanCalls === 0) {
      report(
        FLASHLOAN_NO_LOAN_RULE,
        'warning',
        `No call to ${[...this.flashLoanFunctions].join(' / ')} on lender ${lender} was found in the trace`,
        'Pass the lender address and its flash-loan function names (flashLoanFunctions).',
      );
    }

    const snapshots = new Map((trace.balances ?? []).map((b) => [b.token, b] as const));
    const loans: LoanResult[] = [];
    for (const [token, borrowed] of principal) {
      const snapshot = snapshots.get(token);
      const balanceDelta =
        snapshot === undefined
          ? (flow.get(token) as bigint)
          : BigInt(snapshot.after) - BigInt(snapshot.before);
      const requiredFee = ceilFee(borrowed, trace.feeBps);
      const floorFee = (borrowed * BigInt(trace.feeBps)) / 10_000n;
      const deficit = balanceDelta >= requiredFee ? 0n : requiredFee - balanceDelta;
      loans.push({ token, principal: borrowed, requiredFee, balanceDelta, deficit });
      if (deficit === 0n) continue;
      if (balanceDelta >= floorFee) {
        report(
          FLASHLOAN_FEE_FLOOR_ROUNDING_RULE,
          'error',
          `Lender accepted ${balanceDelta} on a ${borrowed} borrow of ${token}: the fee was rounded down, ceil(${borrowed} * ${trace.feeBps} / 10000) = ${requiredFee}`,
          'Compute the fee as (principal * fee_bps + 9999) / 10000 so small borrows cannot pay zero.',
        );
      } else {
        report(
          FLASHLOAN_UNDERPAID_RULE,
          'error',
          `Lender balance of ${token} changed by ${balanceDelta} after lending ${borrowed}; at least ${requiredFee} fee was due (short by ${deficit})`,
          'Check balance_after >= balance_before + fee after the callback returns and revert otherwise.',
        );
      }
    }

    return {
      compliant: !diagnostics.some((diagnostic) => diagnostic.severity === 'error'),
      flashLoanCalls,
      loans,
      diagnostics,
    };
  }
}

export function auditFlashLoan(
  trace: FlashLoanTrace,
  options: FlashLoanVerifierOptions = {},
): FlashLoanAuditResult {
  return new FlashLoanInvariantVerifier(options).audit(trace);
}

import { createHash } from 'node:crypto';
import { StrKey } from '@stellar/stellar-base';
import { describe, expect, it } from 'vitest';
import {
  FLASHLOAN_CALLBACK_REENTERS_LENDER_RULE,
  FLASHLOAN_FEE_FLOOR_ROUNDING_RULE,
  FLASHLOAN_LENDER_AUTH_HIJACK_RULE,
  FLASHLOAN_MALFORMED_TRACE_RULE,
  FLASHLOAN_NO_LOAN_RULE,
  FLASHLOAN_RECURSIVE_RULE,
  FLASHLOAN_UNDERPAID_RULE,
  FLASHLOAN_UNTRUSTED_RECEIVER_RULE,
  FlashLoanInvariantVerifier,
  auditFlashLoan,
  ceilFee,
  normalizeTraceEvents,
  type FlashLoanTrace,
  type TraceEventInput,
} from '../../src/soroban/flashLoanVerifier.js';

/** Synthetic contract ids derived from labels; none of them exist on any network. */
const contractId = (label: string): string =>
  StrKey.encodeContract(createHash('sha256').update(label).digest());
const contractHex = (id: string): string => Buffer.from(StrKey.decodeContract(id)).toString('hex');

const VAULT = contractId('vault');
const USDC = contractId('usdc');
const XLM = contractId('xlm');
const RECEIVER = contractId('receiver');
const ATTACKER = contractId('attacker');

const call = (contract: string, fn: string, args: unknown[] = []): TraceEventInput => ({
  type: 'fn_call',
  contract,
  function: fn,
  args,
});
const ret = (contract: string, fn: string): TraceEventInput => ({
  type: 'fn_return',
  contract,
  function: fn,
});
const transfer = (
  token: string,
  from: string,
  to: string,
  amount: bigint | string,
): TraceEventInput => ({ type: 'transfer', contract: token, from, to, amount: amount.toString() });

/** borrow -> transfer out -> callback (repay inside) -> return. */
function loanEvents(
  principal: bigint,
  repaid: bigint,
  extra: TraceEventInput[] = [],
): TraceEventInput[] {
  return [
    call(VAULT, 'flash_loan', [RECEIVER, USDC, principal.toString()]),
    call(USDC, 'transfer', [VAULT, RECEIVER, principal.toString()]),
    transfer(USDC, VAULT, RECEIVER, principal),
    ret(USDC, 'transfer'),
    call(RECEIVER, 'exec_op', [USDC, principal.toString()]),
    ...extra,
    call(USDC, 'transfer', [RECEIVER, VAULT, repaid.toString()]),
    transfer(USDC, RECEIVER, VAULT, repaid),
    ret(USDC, 'transfer'),
    ret(RECEIVER, 'exec_op'),
    ret(VAULT, 'flash_loan'),
  ];
}

const trace = (
  events: TraceEventInput[],
  overrides: Partial<FlashLoanTrace> = {},
): FlashLoanTrace => ({
  lender: VAULT,
  feeBps: 9,
  events,
  ...overrides,
});

const rules = (result: { diagnostics: { rule: string }[] }): string[] =>
  result.diagnostics.map((d) => d.rule);

describe('ceilFee', () => {
  it('rounds the fee up so a 1-stroop borrow still pays 1 stroop', () => {
    expect(ceilFee(1n, 9)).toBe(1n);
    expect(ceilFee(10_000n, 9)).toBe(9n);
    expect(ceilFee(10_001n, 9)).toBe(10n);
    expect(ceilFee(0n, 9)).toBe(0n);
    expect(ceilFee(12345n, 0)).toBe(0n);
    // i128 max principal stays exact.
    const max = (1n << 127n) - 1n;
    expect(ceilFee(max, 10_000)).toBe(max);
  });

  it('rejects negative inputs', () => {
    expect(() => ceilFee(-1n, 9)).toThrow(/non-negative/);
    expect(() => ceilFee(1n, -1)).toThrow(/non-negative/);
    expect(() => ceilFee(1n, 1.5)).toThrow(/non-negative/);
  });
});

describe('FlashLoanInvariantVerifier', () => {
  it('passes a compliant borrow-callback-repay cycle', () => {
    const result = auditFlashLoan(trace(loanEvents(1_000_000n, 1_000_900n)));
    expect(result.diagnostics).toEqual([]);
    expect(result.compliant).toBe(true);
    expect(result.loans).toEqual([
      {
        token: USDC,
        principal: 1_000_000n,
        requiredFee: 900n,
        balanceDelta: 900n,
        deficit: 0n,
      },
    ]);
    expect(result.flashLoanCalls).toBe(1);
  });

  it('flags an under-repaid fee with the exact deficit', () => {
    const result = auditFlashLoan(trace(loanEvents(1_000_000n, 1_000_500n)));
    expect(rules(result)).toEqual([FLASHLOAN_UNDERPAID_RULE]);
    expect(result.loans[0]?.deficit).toBe(400n);
    expect(result.compliant).toBe(false);
  });

  it('flags a lender that rounds a 1-stroop fee down to zero', () => {
    const result = auditFlashLoan(trace(loanEvents(1n, 1n)));
    expect(rules(result)).toEqual([FLASHLOAN_FEE_FLOOR_ROUNDING_RULE]);
    expect(result.loans[0]).toMatchObject({ principal: 1n, requiredFee: 1n, balanceDelta: 0n });
  });

  it('flags a principal that is never returned', () => {
    const result = auditFlashLoan(trace(loanEvents(5_000n, 0n)));
    expect(rules(result)).toEqual([FLASHLOAN_UNDERPAID_RULE]);
    expect(result.loans[0]?.deficit).toBe(5_005n);
  });

  it('uses explicit balance snapshots when the trace provides them', () => {
    const events = loanEvents(1_000n, 1_001n);
    const good = auditFlashLoan(
      trace(events, { balances: [{ token: USDC, before: '50000', after: '50001' }] }),
    );
    expect(good.compliant).toBe(true);
    const bad = auditFlashLoan(
      trace(events, { balances: [{ token: USDC, before: '50000', after: '49999' }] }),
    );
    expect(rules(bad)).toEqual([FLASHLOAN_UNDERPAID_RULE]);
    expect(bad.loans[0]?.balanceDelta).toBe(-1n);
  });

  it('checks every borrowed token separately', () => {
    const events = [
      call(VAULT, 'flash_loan', [RECEIVER]),
      transfer(USDC, VAULT, RECEIVER, 10_000n),
      transfer(XLM, VAULT, RECEIVER, 20_000n),
      call(RECEIVER, 'exec_op'),
      transfer(USDC, RECEIVER, VAULT, 10_009n),
      transfer(XLM, RECEIVER, VAULT, 20_000n),
      ret(RECEIVER, 'exec_op'),
      ret(VAULT, 'flash_loan'),
    ];
    const result = auditFlashLoan(trace(events));
    expect(rules(result)).toEqual([FLASHLOAN_UNDERPAID_RULE]);
    expect(result.loans.map((loan) => [loan.token, loan.deficit])).toEqual([
      [USDC, 0n],
      [XLM, 18n],
    ]);
  });

  it('detects a recursive flash loan on the same vault inside the callback', () => {
    const inner = [
      call(VAULT, 'flash_loan', [ATTACKER, USDC, '500']),
      transfer(USDC, VAULT, ATTACKER, 500n),
      transfer(USDC, ATTACKER, VAULT, 501n),
      ret(VAULT, 'flash_loan'),
    ];
    const result = auditFlashLoan(trace(loanEvents(1_000_000n, 1_000_900n, inner)));
    expect(rules(result)).toEqual([FLASHLOAN_RECURSIVE_RULE]);
    expect(result.flashLoanCalls).toBe(2);
    expect(result.diagnostics[0]?.message).toContain('depth 3');
  });

  it('warns when the callback re-enters other lender functions', () => {
    const reenter = [call(VAULT, 'deposit', [RECEIVER, '1000']), ret(VAULT, 'deposit')];
    const result = auditFlashLoan(trace(loanEvents(1_000_000n, 1_000_900n, reenter)));
    expect(rules(result)).toEqual([FLASHLOAN_CALLBACK_REENTERS_LENDER_RULE]);
    expect(result.diagnostics[0]?.severity).toBe('warning');
    expect(result.compliant).toBe(true);
  });

  it('flags lender funds moved with lender authority inside the callback', () => {
    const hijack = [
      call(USDC, 'transfer_from', [RECEIVER, VAULT, ATTACKER, '999']),
      transfer(USDC, VAULT, ATTACKER, 999n),
      ret(USDC, 'transfer_from'),
    ];
    const result = auditFlashLoan(trace(loanEvents(1_000_000n, 1_000_900n, hijack)));
    expect(rules(result)).toEqual([FLASHLOAN_LENDER_AUTH_HIJACK_RULE, FLASHLOAN_UNDERPAID_RULE]);
  });

  it('flags a direct transfer from the lender made inside the callback', () => {
    const hijack = [call(USDC, 'transfer', [VAULT, ATTACKER, '1']), ret(USDC, 'transfer')];
    const result = auditFlashLoan(trace(loanEvents(1_000_000n, 1_000_900n, hijack)));
    expect(rules(result)).toEqual([FLASHLOAN_LENDER_AUTH_HIJACK_RULE]);
  });

  it('flags an authorization entry signed for the lender address', () => {
    const result = auditFlashLoan(
      trace(loanEvents(1_000_000n, 1_000_900n), {
        authEntries: [
          { address: null, rootInvocation: { contract: VAULT, function: 'flash_loan' } },
          {
            address: VAULT,
            rootInvocation: {
              contract: RECEIVER,
              function: 'exec_op',
              subInvocations: [{ contract: USDC, function: 'transfer', args: [VAULT, ATTACKER] }],
            },
          },
        ],
      }),
    );
    expect(rules(result)).toEqual([FLASHLOAN_LENDER_AUTH_HIJACK_RULE]);
    expect(result.diagnostics[0]?.message).toContain('exec_op');
  });

  it('warns about receivers outside the allowlist', () => {
    const result = new FlashLoanInvariantVerifier({ allowedReceivers: [ATTACKER] }).audit(
      trace(loanEvents(1_000n, 1_001n)),
    );
    expect(rules(result)).toEqual([FLASHLOAN_UNTRUSTED_RECEIVER_RULE]);
    const allowed = new FlashLoanInvariantVerifier({ allowedReceivers: [RECEIVER] }).audit(
      trace(loanEvents(1_000n, 1_001n)),
    );
    expect(allowed.diagnostics).toEqual([]);
  });

  it('honours custom flash-loan function names', () => {
    const events = loanEvents(1_000n, 1_001n).map((event) =>
      event.type !== 'transfer' && event.function === 'flash_loan'
        ? { ...event, function: 'borrow_now' }
        : event,
    );
    expect(rules(auditFlashLoan(trace(events)))).toEqual([FLASHLOAN_NO_LOAN_RULE]);
    const result = new FlashLoanInvariantVerifier({ flashLoanFunctions: ['borrow_now'] }).audit(
      trace(events),
    );
    expect(result.compliant).toBe(true);
  });

  it('ignores events from calls that failed and were rolled back', () => {
    const events = loanEvents(1_000n, 1_001n);
    events.splice(7, 0, {
      ...transfer(USDC, VAULT, ATTACKER, 500n),
      inSuccessfulContractCall: false,
    });
    expect(auditFlashLoan(trace(events)).compliant).toBe(true);
  });

  it('reports a trace with no flash loan or a malformed event', () => {
    expect(rules(auditFlashLoan(trace([])))).toEqual([FLASHLOAN_NO_LOAN_RULE]);
    const bad = auditFlashLoan(trace([{ type: 'transfer', contract: USDC } as TraceEventInput]));
    expect(rules(bad)).toContain(FLASHLOAN_MALFORMED_TRACE_RULE);
    expect(bad.compliant).toBe(false);
    const unbalanced = auditFlashLoan(trace([ret(VAULT, 'flash_loan')]));
    expect(rules(unbalanced)).toContain(FLASHLOAN_MALFORMED_TRACE_RULE);
  });

  it('reports a trace that ends with calls still open', () => {
    const result = auditFlashLoan(trace([call(VAULT, 'flash_loan'), call(RECEIVER, 'exec_op')]));
    expect(rules(result)).toEqual([FLASHLOAN_MALFORMED_TRACE_RULE]);
    expect(result.diagnostics[0]?.message).toContain('flash_loan > exec_op');
  });

  it('ignores transfers inside the loan that do not touch the lender', () => {
    const swap: TraceEventInput[] = [
      transfer(USDC, RECEIVER, ATTACKER, 77n),
      // A donation of a token that was never borrowed creates no loan entry.
      transfer(XLM, ATTACKER, VAULT, 5n),
      { type: 'fn_call', contract: ATTACKER, function: 'noop' },
      ret(ATTACKER, 'noop'),
    ];
    expect(auditFlashLoan(trace(loanEvents(10_000n, 10_009n, swap))).compliant).toBe(true);
  });

  it('rejects an invalid configuration', () => {
    expect(() => auditFlashLoan(trace([], { feeBps: -1 }))).toThrow(/feeBps/);
    expect(() => auditFlashLoan(trace([], { lender: '' }))).toThrow(/lender/);
    expect(() =>
      auditFlashLoan({ lender: VAULT, events: [] } as unknown as FlashLoanTrace),
    ).toThrow(/feeBps/);
  });
});

describe('Soroban RPC JSON events', () => {
  const sym = (value: string) => ({ symbol: value });
  const addr = (value: string) => ({ address: value });
  const diag = (topics: unknown[], data: unknown, contract?: string, ok = true) => ({
    in_successful_contract_call: ok,
    event: {
      ext: 'v0',
      contract_id: contract ?? null,
      type_: contract === undefined ? 'diagnostic' : 'contract',
      body: { v0: { topics, data } },
    },
  });

  it('normalizes fn_call, fn_return and SEP-41 transfer events', () => {
    const events = normalizeTraceEvents([
      diag([sym('fn_call'), { bytes: contractHex(VAULT) }, sym('flash_loan')], {
        vec: [addr(RECEIVER), { i128: '1000' }],
      }),
      diag(
        [sym('transfer'), addr(VAULT), addr(RECEIVER), { string: 'USDC:G...' }],
        { i128: '1000' },
        USDC,
      ),
      diag([sym('transfer'), addr(RECEIVER), addr(VAULT)], { i128: { hi: 0, lo: 1001 } }, USDC),
      diag(
        [sym('transfer'), addr(RECEIVER), addr(VAULT)],
        { map: [{ key: sym('amount'), val: { i128: '7' } }] },
        USDC,
      ),
      diag([sym('fn_return'), sym('flash_loan')], { void: null }, VAULT),
      diag([sym('mint'), addr(VAULT)], { i128: '1' }, USDC),
      diag([sym('core_metrics'), sym('cpu_insn')], { u64: '1' }),
    ]);
    expect(events).toEqual([
      {
        type: 'fn_call',
        contract: VAULT,
        function: 'flash_loan',
        args: [RECEIVER, '1000'],
        inSuccessfulContractCall: true,
      },
      {
        type: 'transfer',
        contract: USDC,
        from: VAULT,
        to: RECEIVER,
        amount: '1000',
        inSuccessfulContractCall: true,
      },
      {
        type: 'transfer',
        contract: USDC,
        from: RECEIVER,
        to: VAULT,
        amount: '1001',
        inSuccessfulContractCall: true,
      },
      {
        type: 'transfer',
        contract: USDC,
        from: RECEIVER,
        to: VAULT,
        amount: '7',
        inSuccessfulContractCall: true,
      },
      {
        type: 'fn_return',
        contract: VAULT,
        function: 'flash_loan',
        inSuccessfulContractCall: true,
      },
    ]);
  });

  it('audits a full trace given as RPC JSON events', () => {
    const events = [
      diag([sym('fn_call'), { bytes: contractHex(VAULT) }, sym('flash_loan')], { vec: [] }),
      diag([sym('transfer'), addr(VAULT), addr(RECEIVER)], { i128: '10000' }, USDC),
      diag([sym('fn_call'), { bytes: contractHex(RECEIVER) }, sym('exec_op')], { i128: '1' }),
      diag(
        [sym('transfer'), addr(RECEIVER), addr(VAULT)],
        { i128: { hi: '0', lo: '10008' } },
        USDC,
      ),
      diag([sym('fn_return'), sym('exec_op')], { void: null }, RECEIVER),
      diag([sym('fn_return'), sym('flash_loan')], { void: null }, VAULT),
    ];
    const result = auditFlashLoan({ lender: VAULT, feeBps: 9, events });
    expect(rules(result)).toEqual([FLASHLOAN_UNDERPAID_RULE]);
    expect(result.loans[0]?.deficit).toBe(1n);
  });

  it('decodes negative and large i128 hi/lo parts exactly', () => {
    const [event] = normalizeTraceEvents([
      diag(
        [sym('transfer'), addr(VAULT), addr(RECEIVER)],
        { i128: { hi: '-1', lo: '18446744073709551615' } },
        USDC,
      ),
    ]);
    expect(event).toMatchObject({ amount: '-1' });
  });

  it('keeps unusual ScVal arguments and reads void or missing call data as no arguments', () => {
    const events = normalizeTraceEvents([
      diag([sym('fn_call'), { bytes: contractHex(VAULT) }, sym('f')], {
        vec: [{ bool: true }, { u32: { odd: 1 } }, { u32: 7 }, 'plain'],
      }),
      diag([sym('fn_call'), { bytes: contractHex(VAULT) }, sym('g')], { void: null }),
      diag([sym('fn_call'), { bytes: contractHex(VAULT) }, sym('h')], undefined),
      diag(
        [sym('transfer'), addr(VAULT), addr(RECEIVER)],
        {
          map: [
            'junk',
            { key: sym('memo'), val: { u64: '1' } },
            { key: sym('amount'), val: { i128: '3' } },
          ],
        },
        USDC,
      ),
    ]);
    expect(events.map((event) => (event.type === 'fn_call' ? event.args : event.type))).toEqual([
      [{ bool: true }, { odd: 1 }, '7', 'plain'],
      [],
      [],
      'transfer',
    ]);
  });

  it('marks unreadable RPC events as malformed', () => {
    expect(() =>
      normalizeTraceEvents([diag([sym('transfer'), addr(VAULT)], { i128: '1' }, USDC)]),
    ).toThrow(/transfer/);
    expect(() => normalizeTraceEvents([{ event: { body: {} } }])).toThrow(/event/);
    expect(() =>
      normalizeTraceEvents([
        diag([sym('transfer'), addr(VAULT), addr(RECEIVER)], { bool: true }, USDC),
      ]),
    ).toThrow(/amount/);
    expect(() =>
      normalizeTraceEvents([diag([sym('fn_call'), { bytes: 'zz' }, sym('f')], { vec: [] })]),
    ).toThrow(/contract/);
    expect(() => normalizeTraceEvents(['nope'])).toThrow(/event/);
    expect(() => normalizeTraceEvents([{ event: 'x' }])).toThrow(/event/);
    expect(() =>
      normalizeTraceEvents([diag([sym('fn_call'), 'zz', sym('f')], { vec: [] })]),
    ).toThrow(/contract/);
    for (const data of [{ i128: { odd: 1 } }, 'x', { map: 'x' }]) {
      expect(() =>
        normalizeTraceEvents([diag([sym('transfer'), addr(VAULT), addr(RECEIVER)], data, USDC)]),
      ).toThrow(/amount/);
    }
    expect(() => normalizeTraceEvents([{ type: 'mint' }])).toThrow(/unknown trace event type/);
  });
});

import { describe, expect, it } from 'vitest';
import { readFile } from 'node:fs/promises';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import type { xdr } from '@stellar/stellar-base';
import {
  DEFAULT_MAX_BATCH_SIZE,
  MULTITOKEN_REQUIRED_FUNCTIONS,
  MULTITOKEN_RULES,
  MultiTokenBatchValidator,
  ZERO_ACCOUNT_ADDRESS,
  ZERO_CONTRACT_ADDRESS,
  auditMultiTokenBatch,
  multiTokenBatchRuleIds,
  multiTokenBatchRules,
  renderMultiTokenBatchReport,
  type BatchSimulation,
  type MultiTokenBatchResult,
} from '../../src/protocols/multiTokenBatchValidator.js';
import {
  fnEntry,
  moduleOf,
  multiTokenEntries,
  specWasm,
  tAddress,
  tBool,
  tI128,
  tU32,
  tU64,
  tU128,
  tVec,
} from './specTestHelpers.js';

const here = dirname(fileURLToPath(import.meta.url));
const FIXTURES = join(here, '..', 'fixtures', 'multitoken');

const RECIPIENT_A = 'GDVEU3DD4KOFECV66VIHWEZOYX4ZKR3WV27L464SIIPOU2IUI3JCZA57';
const RECIPIENT_B = 'CADQOBYHA4DQOBYHA4DQOBYHA4DQOBYHA4DQOBYHA4DQOBYHA4DQP5KR';
const COMPLIANT_WASM = specWasm(multiTokenEntries());

function rules(result: MultiTokenBatchResult): string[] {
  return result.diagnostics.map((diagnostic) => diagnostic.rule);
}

function replaceFn(name: string, replacement: xdr.ScSpecEntry): xdr.ScSpecEntry[] {
  return multiTokenEntries().map((entry) =>
    entry.switch().name === 'scSpecEntryFunctionV0' && entry.functionV0().name().toString() === name
      ? replacement
      : entry,
  );
}

describe('MultiTokenBatchValidator spec checks', () => {
  it('accepts a compliant batch multi-token interface', () => {
    const result = auditMultiTokenBatch(COMPLIANT_WASM);
    expect(result.ok).toBe(true);
    expect(result.diagnostics).toEqual([]);
    expect(result.functions).toEqual([
      { name: 'transfer_batch', present: true, valid: true },
      { name: 'balance_of_batch', present: true, valid: true },
      { name: 'set_approval_for_all', present: true, valid: true },
    ]);
    expect(MULTITOKEN_REQUIRED_FUNCTIONS).toHaveLength(3);
    const direct = new MultiTokenBatchValidator().validateSpec(COMPLIANT_WASM);
    expect(direct.ok).toBe(true);
    expect(direct.payload).toBeUndefined();
    expect(direct.events).toBeUndefined();
    const failing = new MultiTokenBatchValidator().validateSpec(specWasm([]));
    expect(failing.ok).toBe(false);
  });

  it('reports missing batch entry points', () => {
    const result = auditMultiTokenBatch(specWasm([]));
    expect(result.ok).toBe(false);
    expect(rules(result)).toEqual([
      MULTITOKEN_RULES.missingFunction,
      MULTITOKEN_RULES.missingFunction,
      MULTITOKEN_RULES.missingFunction,
    ]);
    expect(result.functions.every((fn) => !fn.present)).toBe(true);
  });

  it('reports invalid WASM and unreadable specs', () => {
    const invalid = auditMultiTokenBatch(Buffer.from([1, 2, 3]));
    expect(invalid.ok).toBe(false);
    expect(rules(invalid)).toEqual([MULTITOKEN_RULES.invalidWasm]);

    const bare = auditMultiTokenBatch(moduleOf());
    expect(bare.ok).toBe(false);
    expect(rules(bare)).toEqual([MULTITOKEN_RULES.specUnreadable]);
  });

  it('checks transfer_batch vector typing by parameter name and by type fallback', () => {
    const wrong = replaceFn(
      'transfer_batch',
      fnEntry(
        'transfer_batch',
        [
          ['from', tU64()],
          ['token_ids', tVec(tU64())],
          ['recipients', tAddress()],
          ['amounts', tVec(tU128())],
        ],
        [],
      ),
    );
    const wrongResult = auditMultiTokenBatch(specWasm(wrong));
    expect(wrongResult.ok).toBe(false);
    expect(rules(wrongResult)).toEqual(Array(4).fill(MULTITOKEN_RULES.typeMismatch));
    expect(wrongResult.functions.find((fn) => fn.name === 'transfer_batch')?.valid).toBe(false);

    const missing = replaceFn(
      'transfer_batch',
      fnEntry('transfer_batch', [['from', tAddress()]], []),
    );
    const missingResult = auditMultiTokenBatch(specWasm(missing));
    expect(rules(missingResult)).toHaveLength(3);
    expect(missingResult.diagnostics[0]?.message).toContain('Vec<u32> token IDs');

    const unnamed = replaceFn(
      'transfer_batch',
      fnEntry(
        'transfer_batch',
        [
          ['a', tVec(tU32())],
          ['b', tVec(tAddress())],
          ['c', tVec(tI128())],
        ],
        [],
      ),
    );
    expect(auditMultiTokenBatch(specWasm(unnamed)).ok).toBe(true);
  });

  it('checks balance_of_batch inputs and Vec<i128> output', () => {
    const wrong = replaceFn(
      'balance_of_batch',
      fnEntry(
        'balance_of_batch',
        [
          ['token_ids', tVec(tU64())],
          ['owners', tVec(tU64())],
        ],
        [tVec(tU32())],
      ),
    );
    const wrongResult = auditMultiTokenBatch(specWasm(wrong));
    expect(rules(wrongResult)).toEqual(Array(3).fill(MULTITOKEN_RULES.typeMismatch));
    expect(wrongResult.diagnostics[2]?.message).toContain('must return Vec<i128>');

    const missing = replaceFn('balance_of_batch', fnEntry('balance_of_batch', [], []));
    const missingResult = auditMultiTokenBatch(specWasm(missing));
    expect(rules(missingResult)).toEqual(Array(3).fill(MULTITOKEN_RULES.typeMismatch));
    expect(missingResult.diagnostics.some((d) => d.message.includes('no Vec<u32> token IDs'))).toBe(
      true,
    );
    expect(
      missingResult.diagnostics.some((d) => d.message.includes('no Vec<Address> owners')),
    ).toBe(true);
  });

  it('checks set_approval_for_all parameter types', () => {
    const wrong = replaceFn(
      'set_approval_for_all',
      fnEntry(
        'set_approval_for_all',
        [
          ['owner', tU64()],
          ['operator', tU64()],
          ['approved', tU64()],
        ],
        [],
      ),
    );
    const wrongResult = auditMultiTokenBatch(specWasm(wrong));
    expect(rules(wrongResult)).toEqual(Array(4).fill(MULTITOKEN_RULES.typeMismatch));

    const noBool = replaceFn(
      'set_approval_for_all',
      fnEntry(
        'set_approval_for_all',
        [
          ['owner', tAddress()],
          ['operator', tAddress()],
          ['expiration', tU32()],
        ],
        [],
      ),
    );
    const noBoolResult = auditMultiTokenBatch(specWasm(noBool));
    expect(rules(noBoolResult)).toEqual([MULTITOKEN_RULES.typeMismatch]);
    expect(noBoolResult.diagnostics[0]?.message).toContain('two Address parameters and a bool');
  });
});

describe('MultiTokenBatchValidator payload checks', () => {
  const validator = new MultiTokenBatchValidator();

  it('accepts a valid payload and normalizes amounts to decimal strings', () => {
    const result = validator.validatePayload({
      tokenIds: [1n, 2, 3],
      recipients: [RECIPIENT_A, RECIPIENT_B, RECIPIENT_A],
      amounts: [100n, '200', 300],
      from: RECIPIENT_A,
    });
    expect(result.ok).toBe(true);
    expect(result.batchSize).toBe(3);
    expect(result.amounts).toEqual(['100', '200', '300']);
    expect(result.diagnostics).toEqual([]);
  });

  it('warns on an empty batch', () => {
    const result = validator.validatePayload({ tokenIds: [], recipients: [], amounts: [] });
    expect(result.ok).toBe(true);
    expect(rules({ ...result, functions: [] })).toEqual([MULTITOKEN_RULES.emptyBatch]);
  });

  it('reports every mismatched array-length pair', () => {
    const result = validator.validatePayload({
      tokenIds: [1, 2],
      recipients: [RECIPIENT_A, RECIPIENT_B, RECIPIENT_A],
      amounts: [100],
    });
    expect(result.ok).toBe(false);
    expect(
      result.diagnostics.filter((d) => d.rule === MULTITOKEN_RULES.lengthMismatch),
    ).toHaveLength(3);
    expect(result.diagnostics[0]?.message).toContain('tokenIds has 2 entries but amounts has 1');
  });

  it('flags negative, malformed and out-of-range i128 amounts', () => {
    const result = validator.validatePayload({
      tokenIds: [1, 2, 3, 4, 5, 6],
      recipients: [RECIPIENT_A, RECIPIENT_A, RECIPIENT_A, RECIPIENT_A, RECIPIENT_A, RECIPIENT_A],
      amounts: [-1n, '-5', 'abc', 1.5, 1n << 127n, -(1n << 127n) - 1n],
    });
    expect(result.ok).toBe(false);
    expect(
      result.diagnostics.filter((d) => d.rule === MULTITOKEN_RULES.negativeAmount),
    ).toHaveLength(2);
    expect(
      result.diagnostics.filter((d) => d.rule === MULTITOKEN_RULES.invalidAmount),
    ).toHaveLength(2);
    expect(
      result.diagnostics.filter((d) => d.rule === MULTITOKEN_RULES.amountOverflow),
    ).toHaveLength(2);
    expect(result.amounts).toEqual(['-1', '-5']);
    expect(
      validator.validatePayload({ tokenIds: [1], recipients: [RECIPIENT_A], amounts: [1e21] })
        .diagnostics[0]?.rule,
    ).toBe(MULTITOKEN_RULES.invalidAmount);
  });

  it('flags zero or empty recipients and sender', () => {
    const result = validator.validatePayload({
      tokenIds: [1, 2, 3, 4],
      recipients: ['', ZERO_ACCOUNT_ADDRESS, ZERO_CONTRACT_ADDRESS, '0x0000'],
      amounts: [1n, 2n, 3n, 4n],
      from: ZERO_ACCOUNT_ADDRESS,
    });
    expect(
      result.diagnostics.filter((d) => d.rule === MULTITOKEN_RULES.zeroRecipient),
    ).toHaveLength(5);
  });

  it('flags non-u32 token ids and oversized batches', () => {
    const result = new MultiTokenBatchValidator({ maxBatchSize: 2 }).validatePayload({
      tokenIds: [-1, 1.5, 0x1_0000_0000, 4],
      recipients: [RECIPIENT_A, RECIPIENT_A, RECIPIENT_A, RECIPIENT_A],
      amounts: [1n, 2n, 3n, 4n],
    });
    expect(result.diagnostics.filter((d) => d.rule === MULTITOKEN_RULES.typeMismatch)).toHaveLength(
      3,
    );
    expect(rules({ ...result, functions: [] })).toContain(MULTITOKEN_RULES.batchTooLarge);
    expect(DEFAULT_MAX_BATCH_SIZE).toBe(100);
  });

  it('accepts a batch exactly at the default size ceiling', () => {
    const size = 101;
    const result = validator.validatePayload({
      tokenIds: Array.from({ length: size }, (_, index) => index),
      recipients: Array.from({ length: size }, () => RECIPIENT_A),
      amounts: Array.from({ length: size }, () => 1n),
    });
    expect(rules({ ...result, functions: [] })).toContain(MULTITOKEN_RULES.batchTooLarge);
    const atDefault = validator.validatePayload({
      tokenIds: Array.from({ length: DEFAULT_MAX_BATCH_SIZE }, (_, index) => index),
      recipients: Array.from({ length: DEFAULT_MAX_BATCH_SIZE }, () => RECIPIENT_A),
      amounts: Array.from({ length: DEFAULT_MAX_BATCH_SIZE }, () => 1n),
    });
    expect(atDefault.ok).toBe(true);
  });
});

describe('MultiTokenBatchValidator event checks', () => {
  const validator = new MultiTokenBatchValidator();

  it('accepts deterministic contiguous sub-transfer indices', () => {
    const result = validator.auditEvents([{ index: 0 }, { index: 1n }, { data: { index: 2 } }], 3);
    expect(result.ok).toBe(true);
    expect(result.indices).toEqual([0, 1, 2]);
    expect(result.count).toBe(3);
    expect(result.diagnostics).toEqual([]);
  });

  it('reports missing, duplicate, unordered and miscounted events', () => {
    const missing = validator.auditEvents([{ index: 0 }, { name: 'transfer' }], 2);
    expect(missing.ok).toBe(false);
    expect(rules({ ...missing, functions: [] })).toEqual([MULTITOKEN_RULES.eventIndexMissing]);

    const duplicate = validator.auditEvents([{ index: 0 }, { index: 0 }], 2);
    expect(duplicate.ok).toBe(false);
    expect(rules({ ...duplicate, functions: [] })).toEqual([MULTITOKEN_RULES.eventIndexDuplicate]);

    const unordered = validator.auditEvents([{ index: 1 }, { index: 0 }], 2);
    expect(unordered.ok).toBe(false);
    expect(
      unordered.diagnostics.filter((d) => d.rule === MULTITOKEN_RULES.eventIndexOrder),
    ).toHaveLength(2);

    const miscounted = validator.auditEvents([{ index: 0 }], 2);
    expect(miscounted.ok).toBe(false);
    expect(rules({ ...miscounted, functions: [] })).toEqual([MULTITOKEN_RULES.eventCountMismatch]);
  });
});

describe('MultiTokenBatchValidator simulations and fixtures', () => {
  const validator = new MultiTokenBatchValidator();

  async function fixture(name: string): Promise<BatchSimulation> {
    return JSON.parse(await readFile(join(FIXTURES, name), 'utf8')) as BatchSimulation;
  }

  it('accepts a valid atomic batch simulation', () => {
    const result = validator.validate(COMPLIANT_WASM, {
      payload: {
        tokenIds: [1, 2],
        recipients: [RECIPIENT_A, RECIPIENT_B],
        amounts: [10n, 20n],
      },
      events: [
        { name: 'transfer', index: 0 },
        { name: 'transfer', index: 1 },
      ],
      reverted: false,
      appliedCount: 2,
    });
    expect(result.ok).toBe(true);
    expect(result.payload?.ok).toBe(true);
    expect(result.events?.ok).toBe(true);
  });

  it('audits the atomic-revert fixture without flagging partial execution', async () => {
    const simulation = await fixture('atomic-revert.json');
    const result = validator.validate(COMPLIANT_WASM, simulation);
    expect(result.ok).toBe(false);
    expect(rules(result)).toContain(MULTITOKEN_RULES.lengthMismatch);
    expect(rules(result)).not.toContain(MULTITOKEN_RULES.partialExecution);
    expect(result.events).toMatchObject({ ok: true, count: 0, indices: [] });
    expect(result.payload?.ok).toBe(false);
  });

  it('audits the partial-failure fixture and flags partial execution', async () => {
    const simulation = await fixture('partial-failure.json');
    const result = validator.validate(COMPLIANT_WASM, simulation);
    expect(result.ok).toBe(false);
    expect(rules(result)).toContain(MULTITOKEN_RULES.negativeAmount);
    expect(rules(result)).toContain(MULTITOKEN_RULES.partialExecution);
    expect(rules(result)).toContain(MULTITOKEN_RULES.eventCountMismatch);
    expect(result.payload?.amounts).toEqual(['100', '-5']);
    expect(result.events?.indices).toEqual([0]);
  });

  it('flags inconsistent revert and applied counts', () => {
    const payload = {
      tokenIds: [1],
      recipients: [RECIPIENT_A],
      amounts: [10n],
    };
    const revertedWithApplied = validator.validate(COMPLIANT_WASM, {
      payload,
      reverted: true,
      appliedCount: 1,
    });
    expect(rules(revertedWithApplied)).toEqual([MULTITOKEN_RULES.partialExecution]);

    const partialCount = validator.validate(COMPLIANT_WASM, {
      payload: {
        ...payload,
        tokenIds: [1, 2],
        recipients: [RECIPIENT_A, RECIPIENT_A],
        amounts: [10n, 20n],
      },
      events: [{ index: 0 }, { index: 1 }],
      reverted: false,
      appliedCount: 1,
    });
    expect(rules(partialCount)).toEqual([MULTITOKEN_RULES.partialExecution]);

    const failedWithoutRevert = validator.validate(COMPLIANT_WASM, {
      payload,
      events: [{ index: 0 }],
      reverted: false,
      failedAt: 0,
    });
    expect(rules(failedWithoutRevert)).toEqual([MULTITOKEN_RULES.partialExecution]);
  });

  it('honours rule overrides and renders reports', () => {
    const overridden = new MultiTokenBatchValidator({
      rules: { [MULTITOKEN_RULES.missingFunction]: 'off' },
    }).validateSpec(specWasm([]));
    expect(overridden.ok).toBe(true);
    expect(overridden.diagnostics).toEqual([]);

    const valid = renderMultiTokenBatchReport(
      validator.validate(COMPLIANT_WASM, {
        payload: { tokenIds: [1], recipients: [RECIPIENT_A], amounts: [10n] },
        events: [{ index: 0 }],
        reverted: false,
        appliedCount: 1,
      }),
    );
    expect(valid).toContain('SEP-42 multi-token batch-transfer check');
    expect(valid).toContain('required functions: 3/3 conforming');
    expect(valid).toContain('payload: 1 sub-transfer(s), valid');
    expect(valid).toContain('events: 1 emitted, indices [0]');
    expect(valid).toContain('OK');

    const failing = renderMultiTokenBatchReport(
      validator.validate(specWasm([]), {
        payload: { tokenIds: [1], recipients: [''], amounts: [-1n] },
        events: [{ index: 0 }],
        reverted: false,
      }),
    );
    expect(failing).toContain('missing: transfer_batch, balance_of_batch, set_approval_for_all');
    expect(failing).toContain('FAILED');
  });

  it('keeps rule definitions inert', () => {
    for (const rule of multiTokenBatchRules) expect(rule.run({} as never)).toBeUndefined();
    expect(multiTokenBatchRuleIds).toContain(MULTITOKEN_RULES.partialExecution);
    expect(tU64).toBeDefined();
    expect(tBool).toBeDefined();
  });
});

/**
 * SEP-42 Soroban multi-token batch-transfer compatibility and invariant
 * validator.
 *
 * Multi-asset token contracts (bond tranches, fractional RWAs, gaming assets)
 * expose atomic `transfer_batch` and `balance_of_batch` operations next to
 * `set_approval_for_all`. Three classes of bug are common and expensive:
 *
 * 1. The contract spec declares inconsistent vector types (for example
 *    `Vec<u64>` token IDs next to `Vec<i128>` amounts) or omits a batch entry
 *    point.
 * 2. A simulated payload has mismatched array lengths, a negative or
 *    out-of-i128-range amount, an all-zero recipient, or a batch so large it
 *    risks exceeding Soroban CPU or footprint limits.
 * 3. A batch emits non-deterministic sub-transfer events, or fails after
 *    applying part of the batch instead of reverting atomically.
 *
 * All i128 amounts are parsed and bounds-checked with `BigInt`.
 *
 * CLI: stellar-toml-lint verify-batch-token --wasm <file.wasm>
 */
import { StrKey } from '@stellar/stellar-base';
import type { Diagnostic, Rule, RuleOverrides, Severity } from '../types.js';
import {
  decodeContractSpec,
  describeSpecType,
  emptyContractSpec,
  findFunction,
  sameSpecType,
  type ContractSpec,
  type SpecFunction,
  type SpecType,
} from './contractSpec.js';
import { severityFor } from './verifierSupport.js';

export const SEP42_HELP =
  'https://github.com/stellar/stellar-protocol/blob/master/ecosystem/sep-0042.md';

export const MULTITOKEN_RULES = {
  invalidWasm: 'multitoken/invalid-wasm',
  specUnreadable: 'multitoken/spec-unreadable',
  missingFunction: 'multitoken/missing-function',
  typeMismatch: 'multitoken/type-mismatch',
  lengthMismatch: 'multitoken/length-mismatch',
  emptyBatch: 'multitoken/empty-batch',
  invalidAmount: 'multitoken/invalid-amount',
  negativeAmount: 'multitoken/negative-amount',
  amountOverflow: 'multitoken/amount-overflow',
  zeroRecipient: 'multitoken/zero-recipient',
  batchTooLarge: 'multitoken/batch-too-large',
  eventIndexMissing: 'multitoken/event-index-missing',
  eventIndexDuplicate: 'multitoken/event-index-duplicate',
  eventIndexOrder: 'multitoken/event-index-order',
  eventCountMismatch: 'multitoken/event-count-mismatch',
  partialExecution: 'multitoken/partial-execution',
} as const;

/** Default safe batch ceiling before Soroban resource limits become a risk. */
export const DEFAULT_MAX_BATCH_SIZE = 100;

const I128_MIN = -(1n << 127n);
const I128_MAX = (1n << 127n) - 1n;

/** The all-zero Stellar account (G...) and contract (C...) addresses. */
export const ZERO_ACCOUNT_ADDRESS = StrKey.encodeEd25519PublicKey(Buffer.alloc(32));
export const ZERO_CONTRACT_ADDRESS = StrKey.encodeContract(Buffer.alloc(32));

/** Required multi-token entry points. */
export const MULTITOKEN_REQUIRED_FUNCTIONS = [
  'transfer_batch',
  'balance_of_batch',
  'set_approval_for_all',
] as const;

export interface BatchTransferPayload {
  /** u32 token IDs, one per sub-transfer. */
  tokenIds: readonly (number | bigint)[];
  /** Recipient address, one per sub-transfer. */
  recipients: readonly string[];
  /** i128 amount, one per sub-transfer. Negative values are rejected. */
  amounts: readonly (bigint | string | number)[];
  /** Optional sender address; guarded against the zero address when present. */
  from?: string;
}

/** One emitted event for a sub-transfer in a batch. */
export interface SimulatedBatchEvent {
  name?: string;
  /** Deterministic sub-transfer index, zero-based. */
  index?: number | bigint;
  topics?: readonly unknown[];
  /** An object data payload may carry `{ index }` instead of `event.index`. */
  data?: unknown;
  tokenId?: number;
  recipient?: string;
  amount?: bigint | string | number;
}

/** A simulated batch call, including the host outcome. */
export interface BatchSimulation {
  payload: BatchTransferPayload;
  events?: readonly SimulatedBatchEvent[];
  /** True when the simulated batch reverted as a whole. */
  reverted?: boolean;
  /** Number of sub-transfers the simulation reports as applied. */
  appliedCount?: number;
  /** Zero-based sub-transfer index where the simulation failed. */
  failedAt?: number;
}

export interface MultiTokenBatchOptions {
  rules?: RuleOverrides;
  /** Maximum safe batch size. Default {@link DEFAULT_MAX_BATCH_SIZE}. */
  maxBatchSize?: number;
}

export interface BatchFunctionCheck {
  name: string;
  present: boolean;
  valid: boolean;
}

export interface BatchPayloadValidation {
  ok: boolean;
  batchSize: number;
  /** Valid parsed i128 amounts, as decimal strings, in payload order. */
  amounts: string[];
  diagnostics: Diagnostic[];
}

export interface BatchEventAudit {
  ok: boolean;
  count: number;
  indices: number[];
  diagnostics: Diagnostic[];
}

export interface MultiTokenBatchResult {
  diagnostics: Diagnostic[];
  functions: BatchFunctionCheck[];
  payload?: BatchPayloadValidation;
  events?: BatchEventAudit;
  /** No error-severity diagnostic. */
  ok: boolean;
}

type Push = (
  rule: string,
  fallback: Severity,
  message: string,
  path: string,
  suggestion: string,
) => void;

const prim = (name: string): SpecType => ({ kind: 'primitive', name });
const vecOf = (of: SpecType): SpecType => ({ kind: 'vec', of });

function isU32(value: number | bigint): boolean {
  if (typeof value === 'bigint') return value >= 0n && value <= 0xffff_ffffn;
  return Number.isInteger(value) && value >= 0 && value <= 0xffff_ffff;
}

function isZeroAddress(address: string): boolean {
  const trimmed = address.trim();
  return (
    trimmed.length === 0 ||
    trimmed === ZERO_ACCOUNT_ADDRESS ||
    trimmed === ZERO_CONTRACT_ADDRESS ||
    /^0x0+$/i.test(trimmed)
  );
}

function parseI128(value: bigint | string | number): bigint | undefined {
  if (typeof value === 'bigint') return value;
  if (typeof value === 'number') {
    if (!Number.isFinite(value) || !Number.isInteger(value) || !Number.isSafeInteger(value)) {
      return undefined;
    }
    return BigInt(value);
  }
  if (typeof value !== 'string' || !/^-?\d+$/.test(value)) return undefined;
  return BigInt(value);
}

function matchesRole(name: string, pattern: RegExp): boolean {
  return pattern.test(name);
}

function sameVector(type: SpecType, element: SpecType): boolean {
  return type.kind === 'vec' && sameSpecType(type.of, element);
}

function hasInputType(fn: SpecFunction, element: SpecType): boolean {
  return fn.inputs.some((input) => sameVector(input.type, element));
}

const ID_ROLE = /^(?:token_?ids?|ids?)$/i;
const RECIPIENT_ROLE = /^(?:recipients?|tos?|addresses|accounts)$/i;
const AMOUNT_ROLE = /^(?:amounts?|values?|qtys?)$/i;
const OWNER_ROLE = /^(?:owner|from|approver|sender)$/i;
const OPERATOR_ROLE = /^(?:operator|spender|to|approved)$/i;
const APPROVED_ROLE = /^(?:approved|approval|flag|enabled)$/i;

type NamedVectorState = 'present' | 'invalid' | 'missing';

function checkNamedVector(
  fn: SpecFunction,
  pattern: RegExp,
  element: SpecType,
  label: string,
  push: Push,
  path: string,
): NamedVectorState {
  const named = fn.inputs.find((input) => matchesRole(input.name, pattern));
  if (named === undefined) return 'missing';
  if (!sameVector(named.type, element)) {
    push(
      MULTITOKEN_RULES.typeMismatch,
      'error',
      `${fn.name} parameter ${named.name} is ${describeSpecType(named.type)}; expected ${describeSpecType(vecOf(element))}`,
      path,
      `Use ${describeSpecType(vecOf(element))} for ${label}.`,
    );
    return 'invalid';
  }
  return 'present';
}

function checkTransferBatch(fn: SpecFunction, push: Push): boolean {
  const path = `contractspecv0.${fn.name}`;
  let valid = true;
  const idsNamed = checkNamedVector(fn, ID_ROLE, prim('u32'), 'token IDs', push, path);
  const recipientsNamed = checkNamedVector(
    fn,
    RECIPIENT_ROLE,
    prim('address'),
    'recipients',
    push,
    path,
  );
  const amountsNamed = checkNamedVector(fn, AMOUNT_ROLE, prim('i128'), 'amounts', push, path);
  if ([idsNamed, recipientsNamed, amountsNamed].includes('invalid')) valid = false;
  const fromNamed = fn.inputs.find((input) => matchesRole(input.name, OWNER_ROLE));
  if (fromNamed !== undefined && !sameSpecType(fromNamed.type, prim('address'))) {
    valid = false;
    push(
      MULTITOKEN_RULES.typeMismatch,
      'error',
      `${fn.name} parameter ${fromNamed.name} is ${describeSpecType(fromNamed.type)}; expected address`,
      path,
      'Use Address for the sender parameter.',
    );
  }
  const required: { state: NamedVectorState; element: SpecType; label: string }[] = [
    { state: idsNamed, element: prim('u32'), label: 'Vec<u32> token IDs' },
    { state: recipientsNamed, element: prim('address'), label: 'Vec<Address> recipients' },
    { state: amountsNamed, element: prim('i128'), label: 'Vec<i128> amounts' },
  ];
  for (const role of required) {
    if (role.state !== 'missing') continue;
    if (!hasInputType(fn, role.element)) {
      valid = false;
      push(
        MULTITOKEN_RULES.typeMismatch,
        'error',
        `${fn.name} has no ${role.label} parameter`,
        path,
        `Add a ${describeSpecType(vecOf(role.element))} parameter for the batch ${role.label.split(' ').slice(1).join(' ')}.`,
      );
    }
  }
  return valid;
}

function checkBalanceOfBatch(fn: SpecFunction, push: Push): boolean {
  const path = `contractspecv0.${fn.name}`;
  let valid = true;
  const idsNamed = checkNamedVector(fn, ID_ROLE, prim('u32'), 'token IDs', push, path);
  const ownersNamed = checkNamedVector(fn, RECIPIENT_ROLE, prim('address'), 'owners', push, path);
  if (idsNamed === 'invalid' || ownersNamed === 'invalid') valid = false;
  const required: { state: NamedVectorState; element: SpecType; label: string }[] = [
    { state: idsNamed, element: prim('u32'), label: 'Vec<u32> token IDs' },
    { state: ownersNamed, element: prim('address'), label: 'Vec<Address> owners' },
  ];
  for (const role of required) {
    if (role.state !== 'missing') continue;
    if (!hasInputType(fn, role.element)) {
      valid = false;
      push(
        MULTITOKEN_RULES.typeMismatch,
        'error',
        `${fn.name} has no ${role.label} parameter`,
        path,
        `Add a ${describeSpecType(vecOf(role.element))} parameter.`,
      );
    }
  }
  const output = fn.outputs[0];
  if (fn.outputs.length !== 1 || output === undefined || !sameVector(output, prim('i128'))) {
    valid = false;
    push(
      MULTITOKEN_RULES.typeMismatch,
      'error',
      `${fn.name} must return Vec<i128> balances; got ${fn.outputs.map(describeSpecType).join(', ') || '()'}`,
      path,
      'Return a Vec<i128> with one balance per token id.',
    );
  }
  return valid;
}

function checkSetApprovalForAll(fn: SpecFunction, push: Push): boolean {
  const path = `contractspecv0.${fn.name}`;
  let valid = true;
  const addresses = fn.inputs.filter((input) => sameSpecType(input.type, prim('address')));
  const booleans = fn.inputs.filter((input) => sameSpecType(input.type, prim('bool')));
  const ownerParam = fn.inputs.find((input) => matchesRole(input.name, OWNER_ROLE));
  const operatorParam = fn.inputs.find((input) => matchesRole(input.name, OPERATOR_ROLE));
  const approvedParam = fn.inputs.find((input) => matchesRole(input.name, APPROVED_ROLE));
  for (const [param, expected, label] of [
    [ownerParam, prim('address'), 'owner'],
    [operatorParam, prim('address'), 'operator'],
    [approvedParam, prim('bool'), 'approved flag'],
  ] as const) {
    if (param !== undefined && !sameSpecType(param.type, expected)) {
      valid = false;
      push(
        MULTITOKEN_RULES.typeMismatch,
        'error',
        `${fn.name} parameter ${param.name} is ${describeSpecType(param.type)}; expected ${describeSpecType(expected)}`,
        path,
        `Use ${describeSpecType(expected)} for the ${label}.`,
      );
    }
  }
  if (addresses.length < 2 || booleans.length < 1) {
    valid = false;
    push(
      MULTITOKEN_RULES.typeMismatch,
      'error',
      `${fn.name} must take two Address parameters and a bool approval flag`,
      path,
      'Use set_approval_for_all(owner: Address, operator: Address, approved: bool).',
    );
  }
  return valid;
}

function specCheckDiagnostics(
  spec: ContractSpec,
  functions: string[],
  push: Push,
): BatchFunctionCheck[] {
  const checks: BatchFunctionCheck[] = [];
  for (const name of functions) {
    const fn = findFunction(spec, name);
    if (fn === undefined) {
      push(
        MULTITOKEN_RULES.missingFunction,
        'error',
        `Contract spec is missing the multi-token function ${name}`,
        'contractspecv0',
        `Export ${name} with the SEP-42 batch interface signature.`,
      );
      checks.push({ name, present: false, valid: false });
      continue;
    }
    let valid = true;
    if (name === 'transfer_batch') valid = checkTransferBatch(fn, push);
    else if (name === 'balance_of_batch') valid = checkBalanceOfBatch(fn, push);
    else if (name === 'set_approval_for_all') valid = checkSetApprovalForAll(fn, push);
    checks.push({ name, present: true, valid });
  }
  return checks;
}

function eventIndex(event: SimulatedBatchEvent): number | undefined {
  const read = (value: unknown): number | undefined => {
    if (typeof value === 'bigint') {
      return value >= 0n && value <= BigInt(Number.MAX_SAFE_INTEGER) ? Number(value) : undefined;
    }
    if (typeof value === 'number') {
      return Number.isInteger(value) && value >= 0 ? value : undefined;
    }
    return undefined;
  };
  const explicit = read(event.index);
  if (explicit !== undefined) return explicit;
  if (event.data !== null && typeof event.data === 'object' && !Array.isArray(event.data)) {
    const nested = read((event.data as Record<string, unknown>).index);
    if (nested !== undefined) return nested;
  }
  return undefined;
}

export class MultiTokenBatchValidator {
  constructor(private readonly options: MultiTokenBatchOptions = {}) {}

  /** Audits the contract spec's multi-token batch interface. */
  validateSpec(wasm: Uint8Array): MultiTokenBatchResult {
    const diagnostics: Diagnostic[] = [];
    const push = this.reporter(diagnostics);
    const functions = this.checkSpecInterface(wasm, push);
    return {
      diagnostics,
      functions,
      ok: diagnostics.every((diagnostic) => diagnostic.severity !== 'error'),
    };
  }

  /** Validates a simulated batch-transfer payload and its emitted events. */
  validate(wasm: Uint8Array, simulation?: BatchSimulation): MultiTokenBatchResult {
    const diagnostics: Diagnostic[] = [];
    const push = this.reporter(diagnostics);
    const functions = this.checkSpecInterface(wasm, push);
    let payload: BatchPayloadValidation | undefined;
    let events: BatchEventAudit | undefined;
    if (simulation !== undefined) {
      payload = this.validatePayload(simulation.payload);
      diagnostics.push(...payload.diagnostics);
      events = this.auditEvents(
        simulation.events ?? [],
        simulation.reverted === true ? 0 : payload.batchSize,
      );
      diagnostics.push(...events.diagnostics);
      this.checkAtomicity(simulation, payload, push);
    }
    return {
      diagnostics,
      functions,
      ...(payload === undefined ? {} : { payload }),
      ...(events === undefined ? {} : { events }),
      ok: diagnostics.every((diagnostic) => diagnostic.severity !== 'error'),
    };
  }

  /** Checks array-length parity, i128 amounts, recipients and batch size. */
  validatePayload(payload: BatchTransferPayload): BatchPayloadValidation {
    const diagnostics: Diagnostic[] = [];
    const push = this.reporter(diagnostics);
    const tokenIds = payload.tokenIds;
    const recipients = payload.recipients;
    const amounts = payload.amounts;
    const batchSize = tokenIds.length;
    const maxBatchSize = this.options.maxBatchSize ?? DEFAULT_MAX_BATCH_SIZE;

    if (batchSize === 0) {
      push(
        MULTITOKEN_RULES.emptyBatch,
        'warning',
        'The batch contains no sub-transfers',
        'payload.tokenIds',
        'Submit at least one token transfer per batch.',
      );
    }
    if (tokenIds.length !== amounts.length) {
      push(
        MULTITOKEN_RULES.lengthMismatch,
        'error',
        `tokenIds has ${tokenIds.length} entries but amounts has ${amounts.length}`,
        'payload.amounts',
        'Pass one amount per token id so ids.len() === amounts.len().',
      );
    }
    if (tokenIds.length !== recipients.length) {
      push(
        MULTITOKEN_RULES.lengthMismatch,
        'error',
        `tokenIds has ${tokenIds.length} entries but recipients has ${recipients.length}`,
        'payload.recipients',
        'Pass one recipient per token id so ids.len() === recipients.len().',
      );
    }
    if (recipients.length !== amounts.length) {
      push(
        MULTITOKEN_RULES.lengthMismatch,
        'error',
        `recipients has ${recipients.length} entries but amounts has ${amounts.length}`,
        'payload.amounts',
        'Pass one amount per recipient.',
      );
    }
    if (batchSize > maxBatchSize) {
      push(
        MULTITOKEN_RULES.batchTooLarge,
        'error',
        `Batch has ${batchSize} sub-transfers, above the safe limit of ${maxBatchSize}; it risks exceeding Soroban CPU instruction or footprint limits`,
        'payload.tokenIds',
        `Split the batch into chunks of at most ${maxBatchSize} sub-transfers.`,
      );
    }
    tokenIds.forEach((id, index) => {
      if (!isU32(id)) {
        push(
          MULTITOKEN_RULES.typeMismatch,
          'error',
          `tokenIds[${index}] is not a u32 token id`,
          `payload.tokenIds[${index}]`,
          'Use a u32 token id between 0 and 4294967295.',
        );
      }
    });
    const normalized: string[] = [];
    amounts.forEach((raw, index) => {
      const amount = parseI128(raw);
      if (amount === undefined) {
        push(
          MULTITOKEN_RULES.invalidAmount,
          'error',
          `amounts[${index}] is not a valid integer i128 amount`,
          `payload.amounts[${index}]`,
          'Pass an integer amount, or a decimal string for values beyond Number.MAX_SAFE_INTEGER.',
        );
        return;
      }
      if (amount < I128_MIN || amount > I128_MAX) {
        push(
          MULTITOKEN_RULES.amountOverflow,
          'error',
          `amounts[${index}] is outside the signed 128-bit range`,
          `payload.amounts[${index}]`,
          'Keep every amount within i128 bounds.',
        );
        return;
      }
      if (amount < 0n) {
        push(
          MULTITOKEN_RULES.negativeAmount,
          'error',
          `amounts[${index}] is ${amount.toString()}; batch amounts must be non-negative`,
          `payload.amounts[${index}]`,
          'Use a non-negative amount; use a separate burn or clawback path for debits.',
        );
      }
      normalized.push(amount.toString());
    });
    recipients.forEach((recipient, index) => {
      if (typeof recipient !== 'string' || isZeroAddress(recipient)) {
        push(
          MULTITOKEN_RULES.zeroRecipient,
          'error',
          `recipients[${index}] is the zero or empty address`,
          `payload.recipients[${index}]`,
          'Replace the zero recipient with a valid owner address before submitting the batch.',
        );
      }
    });
    if (payload.from !== undefined && isZeroAddress(payload.from)) {
      push(
        MULTITOKEN_RULES.zeroRecipient,
        'error',
        'payload.from is the zero or empty address',
        'payload.from',
        'Set from to the account that authorizes the batch transfer.',
      );
    }
    return {
      ok: diagnostics.every((diagnostic) => diagnostic.severity !== 'error'),
      batchSize,
      amounts: normalized,
      diagnostics,
    };
  }

  /** Audits sub-transfer events for deterministic, contiguous zero-based indexing. */
  auditEvents(events: readonly SimulatedBatchEvent[], expectedCount?: number): BatchEventAudit {
    const diagnostics: Diagnostic[] = [];
    const push = this.reporter(diagnostics);
    const indices: number[] = [];
    const seen = new Set<number>();
    let missing = false;
    let duplicate = false;

    events.forEach((event, position) => {
      const index = eventIndex(event);
      if (index === undefined) {
        missing = true;
        push(
          MULTITOKEN_RULES.eventIndexMissing,
          'error',
          `Batch event at position ${position} has no deterministic sub-transfer index`,
          `events[${position}]`,
          'Include the zero-based sub-transfer index in every emitted batch event.',
        );
        return;
      }
      indices.push(index);
      if (seen.has(index)) {
        duplicate = true;
        push(
          MULTITOKEN_RULES.eventIndexDuplicate,
          'error',
          `Sub-transfer index ${index} appears more than once in the batch events`,
          `events[${position}]`,
          'Index each sub-transfer exactly once, in execution order.',
        );
      }
      seen.add(index);
    });

    if (!missing && !duplicate) {
      indices.forEach((index, position) => {
        if (index !== position) {
          push(
            MULTITOKEN_RULES.eventIndexOrder,
            'error',
            `Batch event at position ${position} carries index ${index}; sub-transfers must be indexed 0..${indices.length - 1} in order`,
            `events[${position}]`,
            'Emit each sub-transfer event with its execution index so indexers see a deterministic order.',
          );
        }
      });
    }
    if (expectedCount !== undefined && events.length !== expectedCount) {
      push(
        MULTITOKEN_RULES.eventCountMismatch,
        'error',
        `Batch emitted ${events.length} sub-transfer events for ${expectedCount} requested transfers`,
        'events',
        'Emit exactly one indexed event per sub-transfer; avoid a single aggregate event.',
      );
    }
    return {
      ok: diagnostics.every((diagnostic) => diagnostic.severity !== 'error'),
      count: events.length,
      indices,
      diagnostics,
    };
  }

  private reporter(diagnostics: Diagnostic[]): Push {
    return (rule, fallback, message, path, suggestion) => {
      const severity = severityFor(rule, fallback, this.options.rules);
      if (severity === undefined) return;
      diagnostics.push({
        rule,
        severity,
        category: 'security',
        message,
        path,
        helpUri: SEP42_HELP,
        suggestion,
      });
    };
  }

  private checkSpecInterface(wasm: Uint8Array, push: Push): BatchFunctionCheck[] {
    const decoded = decodeContractSpec(wasm);
    if (decoded.error !== undefined) {
      push(
        decoded.error.startsWith('not a readable WebAssembly module')
          ? MULTITOKEN_RULES.invalidWasm
          : MULTITOKEN_RULES.specUnreadable,
        'error',
        `Cannot audit the multi-token batch interface: ${decoded.error}`,
        'contractspecv0',
        'Pass a readable Soroban contract .wasm that carries a contractspecv0 section.',
      );
      return [];
    }
    const spec: ContractSpec = decoded.spec ?? emptyContractSpec();
    return specCheckDiagnostics(spec, [...MULTITOKEN_REQUIRED_FUNCTIONS], push);
  }

  private checkAtomicity(
    simulation: BatchSimulation,
    payload: BatchPayloadValidation,
    push: Push,
  ): void {
    const events = simulation.events ?? [];
    const applied = simulation.appliedCount ?? 0;
    if (simulation.reverted === true && applied > 0) {
      push(
        MULTITOKEN_RULES.partialExecution,
        'error',
        `Simulation reports a revert but ${applied} sub-transfer(s) were applied; the batch must revert atomically`,
        'simulation',
        'Ensure every failure reverts the full batch and emits no committed sub-transfer events.',
      );
      return;
    }
    if (simulation.reverted === true) return;
    const failed = !payload.ok || simulation.failedAt !== undefined;
    if (failed && (applied > 0 || events.length > 0)) {
      push(
        MULTITOKEN_RULES.partialExecution,
        'error',
        `Simulated batch failure left ${applied} sub-transfer(s) applied and ${events.length} event(s) emitted; transfer_batch must revert atomically`,
        'simulation',
        'Revert the whole batch on any sub-transfer error instead of applying a prefix.',
      );
    } else if (
      !failed &&
      simulation.appliedCount !== undefined &&
      simulation.appliedCount !== payload.batchSize
    ) {
      push(
        MULTITOKEN_RULES.partialExecution,
        'error',
        `Simulation applied ${simulation.appliedCount} of ${payload.batchSize} sub-transfers without reverting`,
        'simulation',
        'Apply every sub-transfer or revert the whole batch atomically.',
      );
    }
  }
}

/** Convenience wrapper for the CLI. */
export function auditMultiTokenBatch(
  wasm: Uint8Array,
  options: MultiTokenBatchOptions = {},
  simulation?: BatchSimulation,
): MultiTokenBatchResult {
  return new MultiTokenBatchValidator(options).validate(wasm, simulation);
}

/** Plain-text report for the CLI. */
export function renderMultiTokenBatchReport(result: MultiTokenBatchResult): string {
  const lines = ['SEP-42 multi-token batch-transfer check', ''];
  lines.push(
    `  required functions: ${result.functions.filter((fn) => fn.present && fn.valid).length}/${result.functions.length} conforming`,
  );
  const missing = result.functions.filter((fn) => !fn.present).map((fn) => fn.name);
  if (missing.length > 0) lines.push(`  missing: ${missing.join(', ')}`);
  if (result.payload !== undefined) {
    lines.push(
      `  payload: ${result.payload.batchSize} sub-transfer(s), ${result.payload.ok ? 'valid' : 'invalid'}`,
    );
  }
  if (result.events !== undefined) {
    lines.push(
      `  events: ${result.events.count} emitted, indices [${result.events.indices.join(', ')}]`,
    );
  }
  for (const diagnostic of result.diagnostics) {
    lines.push(
      '',
      `${diagnostic.severity}  ${diagnostic.message}  [${diagnostic.rule}]`,
      `  ${diagnostic.suggestion ?? ''}`,
    );
  }
  lines.push('', result.ok ? 'OK' : 'FAILED');
  return `${lines.join('\n')}\n`;
}

const def = (id: string, description: string): Rule => ({
  id,
  category: 'security',
  severity: 'warning',
  description,
  run() {},
});

export const multiTokenBatchRules: Rule[] = [
  def(MULTITOKEN_RULES.invalidWasm, 'The contract file must be a well-formed WebAssembly module'),
  def(MULTITOKEN_RULES.specUnreadable, 'The contract must carry a readable contractspecv0 section'),
  def(
    MULTITOKEN_RULES.missingFunction,
    'A batch token contract must export transfer_batch, balance_of_batch and set_approval_for_all',
  ),
  def(
    MULTITOKEN_RULES.typeMismatch,
    'Batch interface parameters must use consistent Vec<Address>, Vec<u32> and Vec<i128> types',
  ),
  def(
    MULTITOKEN_RULES.lengthMismatch,
    'Batch tokenIds, recipients and amounts must have equal lengths',
  ),
  def(MULTITOKEN_RULES.emptyBatch, 'A batch should contain at least one sub-transfer'),
  def(MULTITOKEN_RULES.invalidAmount, 'Batch amounts must be integer i128 values'),
  def(MULTITOKEN_RULES.negativeAmount, 'Batch amounts must be non-negative'),
  def(MULTITOKEN_RULES.amountOverflow, 'Batch amounts must fit in a signed 128-bit integer'),
  def(MULTITOKEN_RULES.zeroRecipient, 'Batch recipients must not be the zero address'),
  def(
    MULTITOKEN_RULES.batchTooLarge,
    'Batch sizes must stay below Soroban CPU and footprint safety limits',
  ),
  def(
    MULTITOKEN_RULES.eventIndexMissing,
    'Every sub-transfer event must carry a deterministic index',
  ),
  def(MULTITOKEN_RULES.eventIndexDuplicate, 'Sub-transfer event indices must be unique'),
  def(MULTITOKEN_RULES.eventIndexOrder, 'Sub-transfer event indices must run 0..n-1 in order'),
  def(MULTITOKEN_RULES.eventCountMismatch, 'A batch must emit one event per sub-transfer'),
  def(
    MULTITOKEN_RULES.partialExecution,
    'A failed batch must revert atomically with no applied prefix',
  ),
];

export const multiTokenBatchRuleIds: readonly string[] = multiTokenBatchRules.map(
  (rule) => rule.id,
);

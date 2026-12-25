/**
 * SEP-48 Soroban contract specification JSON-ABI exporter and breaking-change
 * comparator.
 *
 * A `contractspecv0` section already describes every exported function, struct,
 * union, enum, error enum and event of a Soroban contract, but it is opaque
 * XDR. SEP-48 gives that specification a canonical JSON representation so
 * documentation generators, client bindings and CI gates can read and diff it.
 *
 * The exporter below renders the specification with deterministic entity order
 * (sorted by name) and deterministic object key order, so exporting the same
 * WASM twice produces identical bytes and a changed WASM produces a minimal
 * git diff. The comparator classifies every difference between two ABIs as
 * `breaking` (callers or indexers can fail) or `non-breaking` (purely
 * additive or documentation-only), recommends a semantic-version bump, and
 * lets CI block a breaking upgrade with a non-zero exit code.
 *
 * CLI:
 *   stellar-toml-lint sep48 export --wasm <file.wasm>
 *   stellar-toml-lint sep48 diff <old.wasm> <new.wasm>
 */
import type { Rule } from '../types.js';
import {
  decodeContractSpec,
  sameSpecType,
  describeSpecType,
  type ContractSpec,
  type SpecEnum,
  type SpecErrorEnum,
  type SpecEvent,
  type SpecFunction,
  type SpecInput,
  type SpecStruct,
  type SpecUnion,
  type SpecType,
} from './contractSpec.js';

export const SEP48_HELP =
  'https://github.com/stellar/stellar-protocol/blob/master/ecosystem/sep-0048.md';

export const SEP48_RULES = {
  invalidWasm: 'sep48/invalid-wasm',
  specUnreadable: 'sep48/spec-unreadable',
  breakingChange: 'sep48/breaking-change',
} as const;

/** Canonical JSON ABI rendered from a `contractspecv0` section. */
export interface Sep48Abi {
  functions: SpecFunction[];
  structs: SpecStruct[];
  unions: SpecUnion[];
  enums: SpecEnum[];
  errorEnums: SpecErrorEnum[];
  events: SpecEvent[];
}

export type Sep48Bump = 'major' | 'minor' | 'patch';
export type Sep48ChangeKind = 'breaking' | 'non-breaking';
export type Sep48Entity = 'function' | 'struct' | 'union' | 'enum' | 'error-enum' | 'event';

export interface Sep48Change {
  kind: Sep48ChangeKind;
  entity: Sep48Entity;
  name: string;
  /** Stable machine-readable change code, e.g. `removed-function`. */
  code: string;
  message: string;
}

export interface Sep48AbiDiff {
  changes: Sep48Change[];
  breaking: Sep48Change[];
  nonBreaking: Sep48Change[];
  recommendedBump: Sep48Bump;
  /** True when no breaking change was found. */
  compatible: boolean;
}

export interface Sep48ExportResult {
  abi?: Sep48Abi;
  /** Canonical JSON string, present when the ABI decoded. */
  json?: string;
  error?: string;
}

export interface Sep48CompareResult {
  diff?: Sep48AbiDiff;
  error?: string;
}

function sortedByName<T extends { name: string }>(items: readonly T[]): T[] {
  return [...items].sort((a, b) => a.name.localeCompare(b.name));
}

/** Sorts entities by name and drops empty values so output is stable. */
export function canonicalAbi(spec: ContractSpec): Sep48Abi {
  return {
    functions: sortedByName(spec.functions),
    structs: sortedByName(spec.structs),
    unions: sortedByName(spec.unions),
    enums: sortedByName(spec.enums),
    errorEnums: sortedByName(spec.errorEnums),
    events: sortedByName(spec.events),
  };
}

/** Rebuilds every object with keys in lexicographic order. */
function sortObjectKeys(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(sortObjectKeys);
  if (value === null || typeof value !== 'object') return value;
  const record = value as Record<string, unknown>;
  const sorted: Record<string, unknown> = {};
  for (const key of Object.keys(record).sort((a, b) => a.localeCompare(b))) {
    sorted[key] = sortObjectKeys(record[key]);
  }
  return sorted;
}

/** Deterministic pretty JSON: object keys sorted, two-space indent. */
export function canonicalJson(value: unknown): string {
  return JSON.stringify(sortObjectKeys(value), null, 2);
}

function sameNameSet<T extends { name: string }>(a: readonly T[], b: readonly T[]): boolean {
  if (a.length !== b.length) return false;
  const names = new Set(a.map((item) => item.name));
  return b.every((item) => names.has(item.name));
}

function describeInputs(inputs: readonly SpecInput[]): string {
  const body = inputs.map((input) => `${input.name}: ${describeSpecType(input.type)}`).join(', ');
  return `(${body})`;
}

function describeOutputs(outputs: readonly SpecType[]): string {
  return outputs.map(describeSpecType).join(', ') || '()';
}

function compareFunctions(
  oldAbi: Sep48Abi,
  newAbi: Sep48Abi,
  add: (change: Omit<Sep48Change, 'kind'> & { kind?: Sep48ChangeKind }) => void,
): void {
  const oldFns = new Map(oldAbi.functions.map((fn) => [fn.name, fn]));
  const newFns = new Map(newAbi.functions.map((fn) => [fn.name, fn]));
  for (const [name] of oldFns) {
    if (!newFns.has(name)) {
      add({
        kind: 'breaking',
        entity: 'function',
        name,
        code: 'removed-function',
        message: `Function ${name} was removed`,
      });
    }
  }
  for (const [name, next] of newFns) {
    const prev = oldFns.get(name);
    if (prev === undefined) {
      add({
        kind: 'non-breaking',
        entity: 'function',
        name,
        code: 'added-function',
        message: `Function ${next.name}${describeInputs(next.inputs)} was added`,
      });
      continue;
    }
    compareFunctionSignature(prev, next, add);
  }
}

function compareFunctionSignature(
  prev: SpecFunction,
  next: SpecFunction,
  add: (change: Omit<Sep48Change, 'kind'> & { kind?: Sep48ChangeKind }) => void,
): void {
  const name = next.name;
  if (prev.inputs.length !== next.inputs.length) {
    add({
      kind: 'breaking',
      entity: 'function',
      name,
      code: 'changed-arguments',
      message: `Function ${name} arguments changed from ${describeInputs(prev.inputs)} to ${describeInputs(next.inputs)}`,
    });
  } else {
    prev.inputs.forEach((input, index) => {
      const candidate = next.inputs[index] as SpecInput;
      if (input.name !== candidate.name) {
        add({
          kind: 'breaking',
          entity: 'function',
          name,
          code: 'changed-argument-order',
          message: `Function ${name} argument ${index + 1} changed from ${input.name} to ${candidate.name}`,
        });
      } else if (!sameSpecType(input.type, candidate.type)) {
        add({
          kind: 'breaking',
          entity: 'function',
          name,
          code: 'changed-argument-type',
          message: `Function ${name} argument ${input.name} changed from ${describeSpecType(input.type)} to ${describeSpecType(candidate.type)}`,
        });
      }
    });
  }
  if (
    prev.outputs.length !== next.outputs.length ||
    prev.outputs.some((output, index) => !sameSpecType(output, next.outputs[index] as SpecType))
  ) {
    add({
      kind: 'breaking',
      entity: 'function',
      name,
      code: 'changed-return-type',
      message: `Function ${name} return type changed from ${describeOutputs(prev.outputs)} to ${describeOutputs(next.outputs)}`,
    });
  }
  if ((prev.doc ?? '') !== (next.doc ?? '')) {
    add({
      kind: 'non-breaking',
      entity: 'function',
      name,
      code: 'updated-doc',
      message:
        prev.doc === undefined
          ? `Documentation added to function ${name}`
          : `Documentation updated on function ${name}`,
    });
  }
}

function compareStructs(
  oldAbi: Sep48Abi,
  newAbi: Sep48Abi,
  add: (change: Omit<Sep48Change, 'kind'> & { kind?: Sep48ChangeKind }) => void,
): void {
  const oldStructs = new Map(oldAbi.structs.map((item) => [item.name, item]));
  const newStructs = new Map(newAbi.structs.map((item) => [item.name, item]));
  for (const [name] of oldStructs) {
    if (!newStructs.has(name)) {
      add({
        kind: 'breaking',
        entity: 'struct',
        name,
        code: 'removed-struct',
        message: `Struct ${name} was removed`,
      });
    }
  }
  for (const [name, next] of newStructs) {
    const prev = oldStructs.get(name);
    if (prev === undefined) {
      add({
        kind: 'non-breaking',
        entity: 'struct',
        name,
        code: 'added-struct',
        message: `Struct ${name} was added`,
      });
      continue;
    }
    const oldNames = prev.fields.map((field) => field.name);
    const newNames = next.fields.map((field) => field.name);
    const sameSet = sameNameSet(prev.fields, next.fields);
    const reordered =
      sameSet &&
      oldNames.length === newNames.length &&
      oldNames.some((fieldName, index) => fieldName !== newNames[index]);
    if (reordered) {
      add({
        kind: 'breaking',
        entity: 'struct',
        name,
        code: 'reordered-fields',
        message: `Struct ${name} fields were reordered`,
      });
    }
    for (const field of prev.fields) {
      if (!newNames.includes(field.name)) {
        add({
          kind: 'breaking',
          entity: 'struct',
          name,
          code: 'removed-field',
          message: `Struct ${name} field ${field.name} was removed`,
        });
      }
    }
    for (const field of next.fields) {
      const prior = prev.fields.find((candidate) => candidate.name === field.name);
      if (prior === undefined) {
        add({
          kind: 'breaking',
          entity: 'struct',
          name,
          code: 'added-field',
          message: `Struct ${name} field ${field.name} was added, changing its XDR layout`,
        });
      } else if (!sameSpecType(prior.type, field.type)) {
        add({
          kind: 'breaking',
          entity: 'struct',
          name,
          code: 'changed-field-type',
          message: `Struct ${name} field ${field.name} changed from ${describeSpecType(prior.type)} to ${describeSpecType(field.type)}`,
        });
      }
    }
    if ((prev.doc ?? '') !== (next.doc ?? '')) {
      add({
        kind: 'non-breaking',
        entity: 'struct',
        name,
        code: 'updated-doc',
        message:
          prev.doc === undefined
            ? `Documentation added to struct ${name}`
            : `Documentation updated on struct ${name}`,
      });
    }
  }
}

function compareUnions(
  oldAbi: Sep48Abi,
  newAbi: Sep48Abi,
  add: (change: Omit<Sep48Change, 'kind'> & { kind?: Sep48ChangeKind }) => void,
): void {
  const oldUnions = new Map(oldAbi.unions.map((item) => [item.name, item]));
  const newUnions = new Map(newAbi.unions.map((item) => [item.name, item]));
  for (const [name] of oldUnions) {
    if (!newUnions.has(name)) {
      add({
        kind: 'breaking',
        entity: 'union',
        name,
        code: 'removed-union',
        message: `Union ${name} was removed`,
      });
    }
  }
  for (const [name, next] of newUnions) {
    const prev = oldUnions.get(name);
    if (prev === undefined) {
      add({
        kind: 'non-breaking',
        entity: 'union',
        name,
        code: 'added-union',
        message: `Union ${name} was added`,
      });
      continue;
    }
    const oldNames = prev.cases.map((item) => item.name);
    const newNames = next.cases.map((item) => item.name);
    const reordered =
      sameNameSet(prev.cases, next.cases) &&
      oldNames.some((caseName, index) => caseName !== newNames[index]);
    if (reordered) {
      add({
        kind: 'breaking',
        entity: 'union',
        name,
        code: 'reordered-cases',
        message: `Union ${name} cases were reordered, changing their ordinals`,
      });
    }
    for (const oldCase of prev.cases) {
      const newCase = next.cases.find((item) => item.name === oldCase.name);
      if (newCase === undefined) {
        add({
          kind: 'breaking',
          entity: 'union',
          name,
          code: 'removed-case',
          message: `Union ${name} case ${oldCase.name} was removed`,
        });
      } else if (
        oldCase.types.length !== newCase.types.length ||
        oldCase.types.some((type, index) => !sameSpecType(type, newCase.types[index] as SpecType))
      ) {
        add({
          kind: 'breaking',
          entity: 'union',
          name,
          code: 'changed-case-type',
          message: `Union ${name} case ${oldCase.name} payload changed`,
        });
      }
    }
    for (const newCase of next.cases) {
      if (!prev.cases.some((item) => item.name === newCase.name)) {
        add({
          kind: 'non-breaking',
          entity: 'union',
          name,
          code: 'added-case',
          message: `Union ${name} case ${newCase.name} was added`,
        });
      }
    }
    if ((prev.doc ?? '') !== (next.doc ?? '')) {
      add({
        kind: 'non-breaking',
        entity: 'union',
        name,
        code: 'updated-doc',
        message:
          prev.doc === undefined
            ? `Documentation added to union ${name}`
            : `Documentation updated on union ${name}`,
      });
    }
  }
}

function compareEnumEntities<
  T extends { name: string; cases: { name: string; value: number }[]; doc?: string },
>(
  oldItems: readonly T[],
  newItems: readonly T[],
  entity: 'enum' | 'error-enum',
  label: string,
  add: (change: Omit<Sep48Change, 'kind'> & { kind?: Sep48ChangeKind }) => void,
): void {
  const oldMap = new Map(oldItems.map((item) => [item.name, item]));
  const newMap = new Map(newItems.map((item) => [item.name, item]));
  for (const [name] of oldMap) {
    if (!newMap.has(name)) {
      add({
        kind: 'breaking',
        entity,
        name,
        code: entity === 'error-enum' ? 'removed-error-enum' : 'removed-enum',
        message: `${label} ${name} was removed`,
      });
    }
  }
  for (const [name, next] of newMap) {
    const prev = oldMap.get(name);
    if (prev === undefined) {
      add({
        kind: 'non-breaking',
        entity,
        name,
        code: entity === 'error-enum' ? 'added-error-enum' : 'added-enum',
        message: `${label} ${name} was added`,
      });
      continue;
    }
    for (const oldCase of prev.cases) {
      const newCase = next.cases.find((item) => item.name === oldCase.name);
      if (newCase === undefined) {
        add({
          kind: 'breaking',
          entity,
          name,
          code: entity === 'error-enum' ? 'removed-error-code' : 'removed-case',
          message:
            entity === 'error-enum'
              ? `${label} ${name} error code ${oldCase.name} (${oldCase.value}) was removed`
              : `${label} ${name} case ${oldCase.name} was removed`,
        });
      } else if (newCase.value !== oldCase.value) {
        add({
          kind: 'breaking',
          entity,
          name,
          code: 'changed-case-value',
          message: `${label} ${name} case ${oldCase.name} changed value from ${oldCase.value} to ${newCase.value}`,
        });
      }
    }
    for (const newCase of next.cases) {
      if (!prev.cases.some((item) => item.name === newCase.name)) {
        add({
          kind: 'non-breaking',
          entity,
          name,
          code: entity === 'error-enum' ? 'added-error-code' : 'added-case',
          message:
            entity === 'error-enum'
              ? `${label} ${name} error code ${newCase.name} (${newCase.value}) was added`
              : `${label} ${name} case ${newCase.name} was added`,
        });
      }
    }
    if ((prev.doc ?? '') !== (next.doc ?? '')) {
      add({
        kind: 'non-breaking',
        entity,
        name,
        code: 'updated-doc',
        message:
          prev.doc === undefined
            ? `Documentation added to ${label} ${name}`
            : `Documentation updated on ${label} ${name}`,
      });
    }
  }
}

function compareEvents(
  oldAbi: Sep48Abi,
  newAbi: Sep48Abi,
  add: (change: Omit<Sep48Change, 'kind'> & { kind?: Sep48ChangeKind }) => void,
): void {
  const oldEvents = new Map(oldAbi.events.map((item) => [item.name, item]));
  const newEvents = new Map(newAbi.events.map((item) => [item.name, item]));
  for (const [name] of oldEvents) {
    if (!newEvents.has(name)) {
      add({
        kind: 'breaking',
        entity: 'event',
        name,
        code: 'removed-event',
        message: `Event ${name} was removed`,
      });
    }
  }
  for (const [name, next] of newEvents) {
    const prev = oldEvents.get(name);
    if (prev === undefined) {
      add({
        kind: 'non-breaking',
        entity: 'event',
        name,
        code: 'added-event',
        message: `Event ${name} was added`,
      });
      continue;
    }
    const prefixChanged =
      prev.prefixTopics.length !== next.prefixTopics.length ||
      prev.prefixTopics.some((topic, index) => topic !== next.prefixTopics[index]);
    const paramsChanged =
      prev.params.length !== next.params.length ||
      prev.params.some((param, index) => {
        const candidate = next.params[index];
        return (
          candidate === undefined ||
          param.name !== candidate.name ||
          param.location !== candidate.location ||
          !sameSpecType(param.type, candidate.type)
        );
      });
    if (prefixChanged || paramsChanged || prev.dataFormat !== next.dataFormat) {
      add({
        kind: 'breaking',
        entity: 'event',
        name,
        code: 'changed-event',
        message: `Event ${name} topic or data schema changed`,
      });
    }
    if ((prev.doc ?? '') !== (next.doc ?? '')) {
      add({
        kind: 'non-breaking',
        entity: 'event',
        name,
        code: 'updated-doc',
        message:
          prev.doc === undefined
            ? `Documentation added to event ${name}`
            : `Documentation updated on event ${name}`,
      });
    }
  }
}

export class Sep48AbiComparator {
  /** Decodes a WASM or WASM spec into canonical SEP-48 JSON. */
  exportAbi(wasm: Uint8Array): Sep48ExportResult {
    const decoded = decodeContractSpec(wasm);
    if (decoded.error !== undefined) return { error: decoded.error };
    const abi = canonicalAbi(decoded.spec);
    return { abi, json: canonicalJson(abi) };
  }

  /** Classifies every difference between an old ABI and a candidate ABI. */
  compare(oldAbi: Sep48Abi, newAbi: Sep48Abi): Sep48AbiDiff {
    const changes: Sep48Change[] = [];
    const add = (change: Omit<Sep48Change, 'kind'> & { kind?: Sep48ChangeKind }): void => {
      changes.push({ ...change, kind: change.kind ?? 'non-breaking' });
    };
    compareFunctions(oldAbi, newAbi, add);
    compareStructs(oldAbi, newAbi, add);
    compareUnions(oldAbi, newAbi, add);
    compareEnumEntities(oldAbi.enums, newAbi.enums, 'enum', 'Enum', add);
    compareEnumEntities(oldAbi.errorEnums, newAbi.errorEnums, 'error-enum', 'Error enum', add);
    compareEvents(oldAbi, newAbi, add);

    const breaking = changes.filter((change) => change.kind === 'breaking');
    const nonBreaking = changes.filter((change) => change.kind === 'non-breaking');
    const additive = nonBreaking.some((change) => change.code.startsWith('added-'));
    const recommendedBump: Sep48Bump = breaking.length > 0 ? 'major' : additive ? 'minor' : 'patch';
    return {
      changes,
      breaking,
      nonBreaking,
      recommendedBump,
      compatible: breaking.length === 0,
    };
  }

  /** Convenience: decode two WASM binaries and compare their ABIs. */
  compareWasm(oldWasm: Uint8Array, newWasm: Uint8Array): Sep48CompareResult {
    const oldExport = this.exportAbi(oldWasm);
    if (oldExport.error !== undefined || oldExport.abi === undefined) {
      return { error: `old contract: ${oldExport.error ?? 'unreadable ABI'}` };
    }
    const newExport = this.exportAbi(newWasm);
    if (newExport.error !== undefined || newExport.abi === undefined) {
      return { error: `new contract: ${newExport.error ?? 'unreadable ABI'}` };
    }
    return { diff: this.compare(oldExport.abi, newExport.abi) };
  }
}

/** Plain-text report for `sep48 diff`. */
export function renderSep48Diff(diff: Sep48AbiDiff): string {
  const lines = ['SEP-48 ABI diff', ''];
  if (diff.changes.length === 0) {
    lines.push('  no changes');
  } else {
    for (const change of diff.changes) {
      lines.push(`  [${change.kind}] ${change.code}: ${change.message}`);
    }
  }
  lines.push('', `recommended bump: ${diff.recommendedBump}`);
  lines.push(`compatible: ${diff.compatible ? 'yes' : 'no'}`);
  lines.push('', diff.compatible ? 'OK' : 'BREAKING CHANGES DETECTED');
  return `${lines.join('\n')}\n`;
}

const def = (id: string, description: string): Rule => ({
  id,
  category: 'security',
  severity: 'warning',
  description,
  run() {},
});

export const sep48Rules: Rule[] = [
  def(SEP48_RULES.invalidWasm, 'The contract file must be a well-formed WebAssembly module'),
  def(SEP48_RULES.specUnreadable, 'The contract must carry a readable contractspecv0 section'),
  def(SEP48_RULES.breakingChange, 'Contract upgrades must not introduce breaking ABI changes'),
];

export const sep48RuleIds: readonly string[] = sep48Rules.map((rule) => rule.id);

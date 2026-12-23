/**
 * SEP-47 Soroban contract interface declaration discovery and verifier.
 *
 * SEP-47 lets a Soroban contract advertise which SEP interfaces it implements
 * by storing `sep = "41,40,50"` in its `contractmetav0` metadata section.
 * Wallets and indexers can then discover capabilities without probing, which
 * only helps if the advertisement is true: a contract that declares SEP-41
 * while omitting `transfer` breaks integrations at runtime ("phantom
 * declaration"), and a contract that implements a full interface without
 * declaring it is invisible to discovery ("undeclared implementation").
 *
 * This verifier extracts and parses the tag, checks the exact comma-separated
 * grammar (positive integers, no leading zeros, no duplicates), cross-verifies
 * every supported SEP number against the exported `contractspecv0` function
 * signatures, and reports both kinds of declaration mismatch.
 *
 * CLI: stellar-toml-lint verify-sep47 --wasm <file.wasm>
 */
import type { Diagnostic, Rule, RuleOverrides, Severity } from '../types.js';
import {
  CONTRACT_META_SECTION,
  customSections,
  decodeMetaSection,
  type WasmSectionError,
} from './sep46MetaValidator.js';
import {
  decodeContractSpec,
  describeSpecType,
  findFunction,
  sameSpecType,
  type ContractSpec,
  type SpecFunction,
  type SpecType,
} from './contractSpec.js';
import { severityFor } from './verifierSupport.js';

export const SEP47_HELP =
  'https://github.com/stellar/stellar-protocol/blob/master/ecosystem/sep-0047.md';

export const SEP47_RULES = {
  invalidWasm: 'sep47/invalid-wasm',
  missingMetadata: 'sep47/missing-contractmeta',
  malformedMetadata: 'sep47/malformed-contractmeta',
  missingSep: 'sep47/missing-sep',
  malformedSep: 'sep47/malformed-sep',
  duplicateSep: 'sep47/duplicate-sep',
  specUnreadable: 'sep47/spec-unreadable',
  phantomDeclaration: 'sep47/phantom-declaration',
  undeclaredImplementation: 'sep47/undeclared-implementation',
  unsupportedSep: 'sep47/unsupported-sep',
} as const;

const prim = (name: string): SpecType => ({ kind: 'primitive', name });
const addr = (): SpecType => prim('address');
const udt = (name: string): SpecType => ({ kind: 'udt', name });
const vec = (of: SpecType): SpecType => ({ kind: 'vec', of });
const opt = (of: SpecType): SpecType => ({ kind: 'option', of });

/** One required function of a SEP interface. Argument names are not part of the ABI. */
export interface SepInterfaceFunction {
  name: string;
  inputs: SpecType[];
  outputs: SpecType[];
  /** When true only the exported name is checked (SEP-45 has a wide signature). */
  nameOnly?: boolean;
}

/** The interfaces SEP-47 currently cross-verifies. */
export const SEP47_SUPPORTED_SEPS: readonly number[] = [40, 41, 45, 50];

export const SEP47_INTERFACE_SIGNATURES: Readonly<Record<number, readonly SepInterfaceFunction[]>> =
  {
    40: [
      { name: 'base', inputs: [], outputs: [udt('Asset')] },
      { name: 'assets', inputs: [], outputs: [vec(udt('Asset'))] },
      { name: 'decimals', inputs: [], outputs: [prim('u32')] },
      { name: 'resolution', inputs: [], outputs: [prim('u32')] },
      {
        name: 'price',
        inputs: [udt('Asset'), prim('u64')],
        outputs: [opt(udt('PriceData'))],
      },
      {
        name: 'prices',
        inputs: [udt('Asset'), prim('u32')],
        outputs: [opt(vec(udt('PriceData')))],
      },
      { name: 'lastprice', inputs: [udt('Asset')], outputs: [opt(udt('PriceData'))] },
    ],
    41: [
      { name: 'allowance', inputs: [addr(), addr()], outputs: [prim('i128')] },
      {
        name: 'approve',
        inputs: [addr(), addr(), prim('i128'), prim('u32')],
        outputs: [],
      },
      { name: 'balance', inputs: [addr()], outputs: [prim('i128')] },
      { name: 'decimals', inputs: [], outputs: [prim('u32')] },
      { name: 'name', inputs: [], outputs: [prim('string')] },
      { name: 'symbol', inputs: [], outputs: [prim('string')] },
      { name: 'total_supply', inputs: [], outputs: [prim('i128')] },
      { name: 'transfer', inputs: [addr(), addr(), prim('i128')], outputs: [] },
      {
        name: 'transfer_from',
        inputs: [addr(), addr(), addr(), prim('i128')],
        outputs: [],
      },
    ],
    45: [{ name: 'web_auth_verify', inputs: [], outputs: [], nameOnly: true }],
    50: [
      { name: 'balance', inputs: [addr()], outputs: [prim('u32')] },
      { name: 'owner_of', inputs: [prim('u32')], outputs: [addr()] },
      { name: 'transfer', inputs: [addr(), addr(), prim('u32')], outputs: [] },
      {
        name: 'transfer_from',
        inputs: [addr(), addr(), addr(), prim('u32')],
        outputs: [],
      },
      {
        name: 'approve',
        inputs: [addr(), addr(), prim('u32'), prim('u32')],
        outputs: [],
      },
      { name: 'approve_for_all', inputs: [addr(), addr(), prim('u32')], outputs: [] },
      { name: 'get_approved', inputs: [prim('u32')], outputs: [opt(addr())] },
      { name: 'is_approved_for_all', inputs: [addr(), addr()], outputs: [prim('bool')] },
      { name: 'name', inputs: [], outputs: [prim('string')] },
      { name: 'symbol', inputs: [], outputs: [prim('string')] },
      { name: 'token_uri', inputs: [prim('u32')], outputs: [prim('string')] },
    ],
  };

export interface Sep47TagParse {
  /** Unique valid SEP numbers in declaration order. */
  seps: number[];
  /** One message per formatting, duplicate or value error. */
  errors: string[];
}

/**
 * Parses the SEP-47 `sep` value: comma-separated positive decimal integers
 * with no leading zeros, whitespace, empty entries or duplicates.
 */
export function parseSep47Tags(value: string): Sep47TagParse {
  const seps: number[] = [];
  const errors: string[] = [];
  if (value.length === 0) {
    return { seps, errors: ['sep value is empty'] };
  }
  const seen = new Set<number>();
  for (const part of value.split(',')) {
    if (part.length === 0) {
      errors.push('empty entry between commas');
      continue;
    }
    if (/\s/.test(part)) {
      errors.push(`entry ${JSON.stringify(part)} contains whitespace`);
      continue;
    }
    if (!/^[1-9]\d*$/.test(part)) {
      if (/^0\d+$/.test(part)) errors.push(`entry ${JSON.stringify(part)} has a leading zero`);
      else errors.push(`entry ${JSON.stringify(part)} is not a positive integer`);
      continue;
    }
    const number = Number(part);
    if (!Number.isSafeInteger(number)) {
      errors.push(`entry ${JSON.stringify(part)} is too large`);
      continue;
    }
    if (seen.has(number)) {
      errors.push(`SEP-${number} is listed more than once`);
      continue;
    }
    seen.add(number);
    seps.push(number);
  }
  return { seps, errors };
}

function outputsMatch(expected: readonly SpecType[], actual: readonly SpecType[]): boolean {
  if (expected.length === 0) {
    return (
      actual.length === 0 ||
      (actual.length === 1 && actual[0]?.kind === 'primitive' && actual[0].name === 'void')
    );
  }
  return (
    expected.length === actual.length &&
    expected.every((type, index) => sameSpecType(type, actual[index] as SpecType))
  );
}

function describeOutputs(outputs: readonly SpecType[]): string {
  return outputs.map(describeSpecType).join(', ') || '()';
}

function mismatchDetail(fn: SpecFunction, expected: SepInterfaceFunction): string | undefined {
  if (expected.nameOnly === true) return undefined;
  if (fn.inputs.length !== expected.inputs.length) {
    return `${expected.name} takes ${fn.inputs.length} argument(s), expected ${expected.inputs.length}`;
  }
  for (let index = 0; index < expected.inputs.length; index++) {
    const actualType = fn.inputs[index]?.type as SpecType;
    const expectedType = expected.inputs[index] as SpecType;
    if (!sameSpecType(actualType, expectedType)) {
      return `${expected.name} argument ${index + 1} is ${describeSpecType(actualType)}, expected ${describeSpecType(expectedType)}`;
    }
  }
  if (!outputsMatch(expected.outputs, fn.outputs)) {
    return `${expected.name} returns ${describeOutputs(fn.outputs)}, expected ${describeOutputs(expected.outputs)}`;
  }
  return undefined;
}

export interface Sep47InterfaceCheck {
  sep: number;
  declared: boolean;
  implemented: boolean;
  /** Required functions that are absent from the spec. */
  missing: string[];
  /** Required functions present with a non-conforming signature. */
  mismatched: string[];
}

export interface Sep47Options {
  rules?: RuleOverrides;
}

export interface Sep47Result {
  diagnostics: Diagnostic[];
  declared: number[];
  checks: Sep47InterfaceCheck[];
  /** Supported SEPs fully implemented but not declared. */
  undeclared: number[];
  /** No error-severity diagnostic. */
  ok: boolean;
}

function checkInterface(spec: ContractSpec, sep: number): Sep47InterfaceCheck {
  const functions = SEP47_INTERFACE_SIGNATURES[sep] ?? [];
  const missing: string[] = [];
  const mismatched: string[] = [];
  for (const expected of functions) {
    const fn = findFunction(spec, expected.name);
    if (fn === undefined) {
      missing.push(expected.name);
      continue;
    }
    if (mismatchDetail(fn, expected) !== undefined) mismatched.push(expected.name);
  }
  return {
    sep,
    declared: false,
    implemented: missing.length === 0 && mismatched.length === 0,
    missing,
    mismatched,
  };
}

export class Sep47InterfaceVerifier {
  constructor(private readonly options: Sep47Options = {}) {}

  verify(wasm: Uint8Array): Sep47Result {
    const diagnostics: Diagnostic[] = [];
    const push = (
      rule: string,
      fallback: Severity,
      message: string,
      path: string,
      suggestion: string,
    ): void => {
      const severity = severityFor(rule, fallback, this.options.rules);
      if (severity === undefined) return;
      diagnostics.push({
        rule,
        severity,
        category: 'security',
        message,
        path,
        helpUri: SEP47_HELP,
        suggestion,
      });
    };
    const finish = (
      declared: number[],
      checks: Sep47InterfaceCheck[],
      undeclared: number[],
    ): Sep47Result => ({
      diagnostics,
      declared,
      checks,
      undeclared,
      ok: diagnostics.every((diagnostic) => diagnostic.severity !== 'error'),
    });

    let sections: Uint8Array[];
    try {
      sections = customSections(wasm, CONTRACT_META_SECTION);
    } catch (error) {
      const e = error as WasmSectionError;
      push(
        SEP47_RULES.invalidWasm,
        'error',
        `The file is not a readable WebAssembly module: ${e.message} (offset ${e.offset})`,
        'wasm',
        'Pass the .wasm file that stellar contract build produced.',
      );
      return finish([], [], []);
    }
    if (sections.length === 0) {
      push(
        SEP47_RULES.missingMetadata,
        'warning',
        `The contract has no ${CONTRACT_META_SECTION} section, so it cannot declare SEP interfaces`,
        CONTRACT_META_SECTION,
        'Add SEP-47 metadata with --meta sep=<comma-separated SEP numbers>.',
      );
    }

    const sepValues: string[] = [];
    let metaMalformed = false;
    sections.forEach((section, index) => {
      const decoded = decodeMetaSection(section);
      if (decoded.error !== undefined) {
        metaMalformed = true;
        push(
          SEP47_RULES.malformedMetadata,
          'error',
          `${CONTRACT_META_SECTION} section ${index} is not valid SCMetaEntry XDR at byte ${decoded.error.offset}: ${decoded.error.reason}`,
          `${CONTRACT_META_SECTION}[${index}]`,
          'Rebuild the contract; metadata written by the SDK or stellar-cli is always well-formed.',
        );
        return;
      }
      for (const entry of decoded.entries) {
        if (entry.key === 'sep') sepValues.push(entry.val);
      }
    });

    const declaredSet = new Set<number>();
    if (sepValues.length === 0 && sections.length > 0 && !metaMalformed) {
      push(
        SEP47_RULES.missingSep,
        'warning',
        'The contract metadata does not declare a SEP-47 "sep" tag',
        `${CONTRACT_META_SECTION}.sep`,
        'Declare implemented interfaces, e.g. --meta sep="41,47".',
      );
    }
    if (sepValues.length > 1) {
      push(
        SEP47_RULES.duplicateSep,
        'error',
        `The contract metadata has ${sepValues.length} "sep" entries`,
        `${CONTRACT_META_SECTION}.sep`,
        'Write a single "sep" entry listing every interface once.',
      );
    }
    for (const value of sepValues) {
      const parsed = parseSep47Tags(value);
      for (const error of parsed.errors) {
        push(
          SEP47_RULES.malformedSep,
          'error',
          `Invalid SEP-47 tag ${JSON.stringify(value)}: ${error}`,
          `${CONTRACT_META_SECTION}.sep`,
          'Use comma-separated positive integers with no spaces or leading zeros, e.g. 41,40,50.',
        );
      }
      for (const sep of parsed.seps) declaredSet.add(sep);
    }
    const declared = [...declaredSet];

    const decoded = decodeContractSpec(wasm);
    if (decoded.error !== undefined) {
      push(
        SEP47_RULES.specUnreadable,
        'error',
        `Cannot verify declared SEP interfaces because the contract spec is unreadable: ${decoded.error}`,
        'contractspecv0',
        'Build the contract with the Soroban SDK so contractspecv0 is emitted.',
      );
      return finish(declared, [], []);
    }
    const spec = decoded.spec;

    const checks: Sep47InterfaceCheck[] = [];
    const undeclared: number[] = [];
    for (const sep of declared) {
      if (!SEP47_SUPPORTED_SEPS.includes(sep)) {
        push(
          SEP47_RULES.unsupportedSep,
          'warning',
          `SEP-${sep} is declared but has no built-in signature check, so the claim is unverified`,
          `${CONTRACT_META_SECTION}.sep`,
          'Only SEP-40, SEP-41, SEP-45 and SEP-50 declarations are cross-verified.',
        );
        continue;
      }
      const check = checkInterface(spec, sep);
      check.declared = true;
      checks.push(check);
      if (!check.implemented) {
        const details = [
          ...check.missing.map((name) => `missing ${name}`),
          ...check.mismatched.map((name) => `invalid signature for ${name}`),
        ].join(', ');
        push(
          SEP47_RULES.phantomDeclaration,
          'error',
          `The contract declares SEP-${sep} but does not implement it: ${details}`,
          `${CONTRACT_META_SECTION}.sep`,
          `Implement the SEP-${sep} interface functions or remove ${sep} from the sep tag.`,
        );
      }
    }

    for (const sep of SEP47_SUPPORTED_SEPS) {
      if (declaredSet.has(sep)) continue;
      const check = checkInterface(spec, sep);
      if (!check.implemented) continue;
      undeclared.push(sep);
      push(
        SEP47_RULES.undeclaredImplementation,
        'warning',
        `The contract implements SEP-${sep} but does not declare it in the SEP-47 "sep" tag`,
        `${CONTRACT_META_SECTION}.sep`,
        `Add ${sep} to the sep tag so wallets and indexers can discover the interface.`,
      );
    }

    return finish(declared, checks, undeclared);
  }
}

export function verifySep47(wasm: Uint8Array, options: Sep47Options = {}): Sep47Result {
  return new Sep47InterfaceVerifier(options).verify(wasm);
}

/** Plain-text report for the CLI. */
export function renderSep47Report(result: Sep47Result): string {
  const lines = ['SEP-47 interface declaration check', ''];
  lines.push(
    `  declared: ${result.declared.length > 0 ? result.declared.map((n) => `SEP-${n}`).join(', ') : 'none'}`,
  );
  for (const check of result.checks) {
    lines.push(
      `  SEP-${check.sep}: ${check.implemented ? 'verified' : 'NOT IMPLEMENTED'}${check.missing.length > 0 ? ` (missing: ${check.missing.join(', ')})` : ''}${check.mismatched.length > 0 ? ` (bad signature: ${check.mismatched.join(', ')})` : ''}`,
    );
  }
  if (result.undeclared.length > 0) {
    lines.push(`  undeclared: ${result.undeclared.map((n) => `SEP-${n}`).join(', ')}`);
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

export const sep47Rules: Rule[] = [
  def(SEP47_RULES.invalidWasm, 'The contract file must be a well-formed WebAssembly module'),
  def(
    SEP47_RULES.missingMetadata,
    'Contracts should carry SEP-46 metadata so they can declare SEP interfaces',
  ),
  def(SEP47_RULES.malformedMetadata, 'contractmetav0 must be a stream of valid SCMetaEntry XDR'),
  def(
    SEP47_RULES.missingSep,
    'Contracts should declare their SEP interfaces with the SEP-47 sep tag',
  ),
  def(SEP47_RULES.malformedSep, 'The SEP-47 sep tag must be comma-separated positive integers'),
  def(SEP47_RULES.duplicateSep, 'Each SEP number and sep metadata entry must appear once'),
  def(SEP47_RULES.specUnreadable, 'The contract must carry a readable contractspecv0 section'),
  def(
    SEP47_RULES.phantomDeclaration,
    'Declared SEP interfaces must be implemented by the contract',
  ),
  def(
    SEP47_RULES.undeclaredImplementation,
    'Implemented SEP interfaces should be declared in the sep tag',
  ),
  def(
    SEP47_RULES.unsupportedSep,
    'SEP numbers without a built-in signature check are reported as unverified',
  ),
];

export const sep47RuleIds: readonly string[] = sep47Rules.map((rule) => rule.id);

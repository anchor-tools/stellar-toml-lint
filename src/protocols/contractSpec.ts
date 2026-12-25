/**
 * Shared decoder for a Soroban contract's `contractspecv0` custom section.
 *
 * Several protocol auditors need the same view of a contract's exported
 * interface: SEP-47 cross-verifies declared interface tags against it, SEP-48
 * exports it as canonical JSON ABI and diffs two revisions, SEP-50 validates
 * the NFT interface, and the multi-token batch validator checks its batch
 * entry points. Decoding XDR once here keeps those modules consistent.
 */
import { cereal, xdr } from '@stellar/stellar-base';
import { customSections, type WasmSectionError } from './sep46MetaValidator.js';

/** The custom section Soroban stores contract spec entries in. */
export const CONTRACT_SPEC_SECTION = 'contractspecv0';

export type SpecType =
  | { kind: 'primitive'; name: string }
  | { kind: 'option'; of: SpecType }
  | { kind: 'vec'; of: SpecType }
  | { kind: 'map'; key: SpecType; value: SpecType }
  | { kind: 'tuple'; types: SpecType[] }
  | { kind: 'result'; ok: SpecType; error: SpecType }
  | { kind: 'bytesN'; n: number }
  | { kind: 'udt'; name: string };

export interface SpecInput {
  name: string;
  type: SpecType;
  doc?: string;
}

export interface SpecFunction {
  name: string;
  inputs: SpecInput[];
  outputs: SpecType[];
  doc?: string;
}

export interface SpecStruct {
  name: string;
  fields: SpecInput[];
  doc?: string;
}

export interface SpecUnionCase {
  name: string;
  types: SpecType[];
  doc?: string;
}

export interface SpecUnion {
  name: string;
  cases: SpecUnionCase[];
  doc?: string;
}

export interface SpecEnumCase {
  name: string;
  value: number;
  doc?: string;
}

export interface SpecEnum {
  name: string;
  cases: SpecEnumCase[];
  doc?: string;
}

export interface SpecErrorEnum {
  name: string;
  cases: SpecEnumCase[];
  doc?: string;
}

export type SpecEventLocation = 'topic' | 'data';

export interface SpecEventParam {
  name: string;
  type: SpecType;
  location: SpecEventLocation;
  doc?: string;
}

export interface SpecEvent {
  name: string;
  prefixTopics: string[];
  params: SpecEventParam[];
  dataFormat: 'single' | 'vec' | 'map' | 'unknown';
  doc?: string;
}

export interface ContractSpec {
  functions: SpecFunction[];
  structs: SpecStruct[];
  unions: SpecUnion[];
  enums: SpecEnum[];
  errorEnums: SpecErrorEnum[];
  events: SpecEvent[];
}

export interface SpecDecodeResult {
  spec: ContractSpec;
  /** Number of `contractspecv0` sections found in the module. */
  sections: number;
  /** Set when the module or an XDR entry could not be decoded. */
  error?: string;
}

export function emptyContractSpec(): ContractSpec {
  return { functions: [], structs: [], unions: [], enums: [], errorEnums: [], events: [] };
}

function text(value: string | Buffer): string {
  return value.toString();
}

function optionalDoc(value: string | Buffer): { doc?: string } {
  const doc = text(value);
  return doc.length > 0 ? { doc } : {};
}

export function describeSpecType(type: SpecType): string {
  switch (type.kind) {
    case 'primitive':
      return type.name;
    case 'udt':
      return type.name;
    case 'option':
      return `Option<${describeSpecType(type.of)}>`;
    case 'vec':
      return `Vec<${describeSpecType(type.of)}>`;
    case 'map':
      return `Map<${describeSpecType(type.key)}, ${describeSpecType(type.value)}>`;
    case 'tuple':
      return `(${type.types.map(describeSpecType).join(', ')})`;
    case 'result':
      return `Result<${describeSpecType(type.ok)}, ${describeSpecType(type.error)}>`;
    case 'bytesN':
      return `BytesN<${type.n}>`;
  }
}

export function sameSpecType(a: SpecType, b: SpecType): boolean {
  if (a.kind !== b.kind) return false;
  switch (a.kind) {
    case 'primitive':
      return a.name === (b as typeof a).name;
    case 'udt':
      return a.name === (b as typeof a).name;
    case 'option':
      return sameSpecType(a.of, (b as typeof a).of);
    case 'vec':
      return sameSpecType(a.of, (b as typeof a).of);
    case 'map': {
      const other = b as typeof a;
      return sameSpecType(a.key, other.key) && sameSpecType(a.value, other.value);
    }
    case 'tuple': {
      const other = b as typeof a;
      return (
        a.types.length === other.types.length &&
        a.types.every((type, index) => sameSpecType(type, other.types[index] as SpecType))
      );
    }
    case 'result': {
      const other = b as typeof a;
      return sameSpecType(a.ok, other.ok) && sameSpecType(a.error, other.error);
    }
    case 'bytesN':
      return a.n === (b as typeof a).n;
  }
}

export function describeSpecFunction(fn: SpecFunction): string {
  const inputs = fn.inputs
    .map((input) => `${input.name}: ${describeSpecType(input.type)}`)
    .join(', ');
  const outputs = fn.outputs.map(describeSpecType).join(', ') || '()';
  return `${fn.name}(${inputs}) -> ${outputs}`;
}

/** Decodes one `ScSpecTypeDef` into the plain model above. */
export function decodeSpecType(type: xdr.ScSpecTypeDef): SpecType {
  switch (type.switch().name) {
    case 'scSpecTypeOption':
      return { kind: 'option', of: decodeSpecType(type.option().valueType()) };
    case 'scSpecTypeVec':
      return { kind: 'vec', of: decodeSpecType(type.vec().elementType()) };
    case 'scSpecTypeMap':
      return {
        kind: 'map',
        key: decodeSpecType(type.map().keyType()),
        value: decodeSpecType(type.map().valueType()),
      };
    case 'scSpecTypeTuple':
      return {
        kind: 'tuple',
        types: type.tuple().valueTypes().map(decodeSpecType),
      };
    case 'scSpecTypeResult':
      return {
        kind: 'result',
        ok: decodeSpecType(type.result().okType()),
        error: decodeSpecType(type.result().errorType()),
      };
    case 'scSpecTypeBytesN':
      return { kind: 'bytesN', n: type.bytesN().n() };
    case 'scSpecTypeUdt':
      return { kind: 'udt', name: text(type.udt().name()) };
    default:
      return {
        kind: 'primitive',
        name: type
          .switch()
          .name.replace(/^scSpecType/, '')
          .toLowerCase(),
      };
  }
}

/** Decodes one `SCSpecEntry` XDR value into `spec`. */
export function decodeSpecEntry(entry: xdr.ScSpecEntry, spec: ContractSpec): void {
  switch (entry.switch().name) {
    case 'scSpecEntryFunctionV0': {
      const fn = entry.functionV0();
      spec.functions.push({
        name: text(fn.name()),
        inputs: fn.inputs().map((input) => ({
          name: text(input.name()),
          type: decodeSpecType(input.type()),
          ...optionalDoc(input.doc()),
        })),
        outputs: fn.outputs().map(decodeSpecType),
        ...optionalDoc(fn.doc()),
      });
      break;
    }
    case 'scSpecEntryUdtStructV0': {
      const udt = entry.udtStructV0();
      spec.structs.push({
        name: text(udt.name()),
        fields: udt.fields().map((field) => ({
          name: text(field.name()),
          type: decodeSpecType(field.type()),
          ...optionalDoc(field.doc()),
        })),
        ...optionalDoc(udt.doc()),
      });
      break;
    }
    case 'scSpecEntryUdtUnionV0': {
      const udt = entry.udtUnionV0();
      spec.unions.push({
        name: text(udt.name()),
        cases: udt.cases().map((unionCase) => {
          if (unionCase.switch().name === 'scSpecUdtUnionCaseTupleV0') {
            const tuple = unionCase.tupleCase();
            return {
              name: text(tuple.name()),
              types: tuple.type().map(decodeSpecType),
              ...optionalDoc(tuple.doc()),
            };
          }
          const voidCase = unionCase.voidCase();
          return {
            name: text(voidCase.name()),
            types: [],
            ...optionalDoc(voidCase.doc()),
          };
        }),
        ...optionalDoc(udt.doc()),
      });
      break;
    }
    case 'scSpecEntryUdtEnumV0': {
      const udt = entry.udtEnumV0();
      spec.enums.push({
        name: text(udt.name()),
        cases: udt.cases().map((enumCase) => ({
          name: text(enumCase.name()),
          value: enumCase.value(),
          ...optionalDoc(enumCase.doc()),
        })),
        ...optionalDoc(udt.doc()),
      });
      break;
    }
    case 'scSpecEntryUdtErrorEnumV0': {
      const udt = entry.udtErrorEnumV0();
      spec.errorEnums.push({
        name: text(udt.name()),
        cases: udt.cases().map((enumCase) => ({
          name: text(enumCase.name()),
          value: enumCase.value(),
          ...optionalDoc(enumCase.doc()),
        })),
        ...optionalDoc(udt.doc()),
      });
      break;
    }
    case 'scSpecEntryEventV0': {
      const event = entry.eventV0();
      const format = event.dataFormat().name;
      spec.events.push({
        name: text(event.name()),
        prefixTopics: event.prefixTopics().map(text),
        params: event.params().map((param) => ({
          name: text(param.name()),
          type: decodeSpecType(param.type()),
          location:
            param.location().name === 'scSpecEventParamLocationTopicList' ? 'topic' : 'data',
          ...optionalDoc(param.doc()),
        })),
        dataFormat:
          format === 'scSpecEventDataFormatSingleValue'
            ? 'single'
            : format === 'scSpecEventDataFormatVec'
              ? 'vec'
              : format === 'scSpecEventDataFormatMap'
                ? 'map'
                : 'unknown',
        ...optionalDoc(event.doc()),
      });
      break;
    }
  }
}

function decodeSection(section: Uint8Array, spec: ContractSpec): void {
  const bytes = Buffer.from(section.buffer, section.byteOffset, section.byteLength);
  const reader = new cereal.XdrReader(bytes);
  while (!reader.eof) {
    const entry = xdr.ScSpecEntry.read(reader as unknown as Buffer);
    decodeSpecEntry(entry, spec);
  }
}

/** Decodes every `contractspecv0` section in a Soroban contract WASM module. */
export function decodeContractSpec(wasm: Uint8Array): SpecDecodeResult {
  const spec = emptyContractSpec();
  let sections: Uint8Array[];
  try {
    sections = customSections(wasm, CONTRACT_SPEC_SECTION);
  } catch (error) {
    const e = error as WasmSectionError;
    return { spec, sections: 0, error: `not a readable WebAssembly module: ${e.message}` };
  }
  if (sections.length === 0) {
    return { spec, sections: 0, error: `no ${CONTRACT_SPEC_SECTION} section found` };
  }
  for (const section of sections) {
    try {
      decodeSection(section, spec);
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error);
      return {
        spec,
        sections: sections.length,
        error: `${CONTRACT_SPEC_SECTION} is not valid SCSpecEntry XDR: ${message}`,
      };
    }
  }
  return { spec, sections: sections.length };
}

/** Looks up a function by name. */
export function findFunction(spec: ContractSpec, name: string): SpecFunction | undefined {
  return spec.functions.find((fn) => fn.name === name);
}

import { describe, expect, it } from 'vitest';
import {
  decodeContractSpec,
  decodeSpecType,
  describeSpecFunction,
  describeSpecType,
  emptyContractSpec,
  findFunction,
  sameSpecType,
  type SpecType,
} from '../../src/protocols/contractSpec.js';
import {
  customSection,
  eventEntry,
  fnEntry,
  moduleOf,
  specWasm,
  structEntry,
  tAddress,
  tBool,
  tBytesN,
  tI128,
  tMap,
  tOpt,
  tResult,
  tString,
  tSymbol,
  tTuple,
  tU32,
  tU64,
  tUdt,
  tVec,
  unionEntry,
} from './specTestHelpers.js';

const prim = (name: string): SpecType => ({ kind: 'primitive', name });
const udt = (name: string): SpecType => ({ kind: 'udt', name });
const vec = (of: SpecType): SpecType => ({ kind: 'vec', of });
const opt = (of: SpecType): SpecType => ({ kind: 'option', of });
const map = (key: SpecType, value: SpecType): SpecType => ({ kind: 'map', key, value });
const tuple = (...types: SpecType[]): SpecType => ({ kind: 'tuple', types });
const result = (ok: SpecType, error: SpecType): SpecType => ({ kind: 'result', ok, error });
const bytesN = (n: number): SpecType => ({ kind: 'bytesN', n });

describe('contractSpec type helpers', () => {
  it('describes every type shape', () => {
    expect(describeSpecType(prim('u32'))).toBe('u32');
    expect(describeSpecType(udt('Asset'))).toBe('Asset');
    expect(describeSpecType(opt(prim('u32')))).toBe('Option<u32>');
    expect(describeSpecType(vec(udt('Asset')))).toBe('Vec<Asset>');
    expect(describeSpecType(map(prim('symbol'), prim('i128')))).toBe('Map<symbol, i128>');
    expect(describeSpecType(tuple(prim('u32'), prim('address')))).toBe('(u32, address)');
    expect(describeSpecType(result(prim('u32'), udt('Error')))).toBe('Result<u32, Error>');
    expect(describeSpecType(bytesN(32))).toBe('BytesN<32>');
  });

  it('compares every type shape structurally', () => {
    expect(sameSpecType(prim('u32'), prim('u32'))).toBe(true);
    expect(sameSpecType(prim('u32'), prim('u64'))).toBe(false);
    expect(sameSpecType(prim('u32'), udt('u32'))).toBe(false);
    expect(sameSpecType(udt('A'), udt('A'))).toBe(true);
    expect(sameSpecType(udt('A'), udt('B'))).toBe(false);
    expect(sameSpecType(opt(prim('u32')), opt(prim('u32')))).toBe(true);
    expect(sameSpecType(opt(prim('u32')), opt(prim('u64')))).toBe(false);
    expect(sameSpecType(vec(prim('u32')), vec(prim('u32')))).toBe(true);
    expect(sameSpecType(vec(prim('u32')), vec(prim('u64')))).toBe(false);
    expect(sameSpecType(map(prim('symbol'), prim('u32')), map(prim('symbol'), prim('u32')))).toBe(
      true,
    );
    expect(sameSpecType(map(prim('symbol'), prim('u32')), map(prim('string'), prim('u32')))).toBe(
      false,
    );
    expect(sameSpecType(map(prim('symbol'), prim('u32')), map(prim('symbol'), prim('u64')))).toBe(
      false,
    );
    expect(sameSpecType(tuple(prim('u32')), tuple(prim('u32')))).toBe(true);
    expect(sameSpecType(tuple(prim('u32')), tuple(prim('u32'), prim('u32')))).toBe(false);
    expect(sameSpecType(tuple(prim('u32')), tuple(prim('u64')))).toBe(false);
    expect(sameSpecType(result(prim('u32'), prim('u32')), result(prim('u32'), prim('u32')))).toBe(
      true,
    );
    expect(sameSpecType(result(prim('u32'), prim('u32')), result(prim('u64'), prim('u32')))).toBe(
      false,
    );
    expect(sameSpecType(result(prim('u32'), prim('u32')), result(prim('u32'), prim('u64')))).toBe(
      false,
    );
    expect(sameSpecType(bytesN(32), bytesN(32))).toBe(true);
    expect(sameSpecType(bytesN(32), bytesN(16))).toBe(false);
  });

  it('describes functions and finds them by name', () => {
    const spec = decodeContractSpec(
      specWasm([
        fnEntry(
          'transfer',
          [
            ['to', tAddress()],
            ['amount', tI128()],
          ],
          [],
        ),
      ]),
    );
    const fn = spec.spec.functions[0];
    expect(fn).toBeDefined();
    expect(describeSpecFunction(fn!)).toBe('transfer(to: address, amount: i128) -> ()');
    expect(describeSpecFunction({ name: 'balance', inputs: [], outputs: [prim('i128')] })).toBe(
      'balance() -> i128',
    );
    expect(findFunction(spec.spec, 'transfer')).toBe(fn);
    expect(findFunction(spec.spec, 'missing')).toBeUndefined();
    expect(emptyContractSpec()).toEqual({
      functions: [],
      structs: [],
      unions: [],
      enums: [],
      errorEnums: [],
      events: [],
    });
  });

  it('decodes every concrete ScSpecTypeDef into the plain model', () => {
    const types = [
      tU32(),
      tU64(),
      tOpt(tU32()),
      tVec(tString()),
      tMap(tSymbol(), tI128()),
      tTuple(tU32(), tAddress()),
      tResult(tU32(), tSymbol()),
      tBytesN(32),
      tUdt('Asset'),
      tBool(),
    ];
    expect(types.map(decodeSpecType)).toEqual([
      { kind: 'primitive', name: 'u32' },
      { kind: 'primitive', name: 'u64' },
      { kind: 'option', of: { kind: 'primitive', name: 'u32' } },
      { kind: 'vec', of: { kind: 'primitive', name: 'string' } },
      {
        kind: 'map',
        key: { kind: 'primitive', name: 'symbol' },
        value: { kind: 'primitive', name: 'i128' },
      },
      {
        kind: 'tuple',
        types: [
          { kind: 'primitive', name: 'u32' },
          { kind: 'primitive', name: 'address' },
        ],
      },
      {
        kind: 'result',
        ok: { kind: 'primitive', name: 'u32' },
        error: { kind: 'primitive', name: 'symbol' },
      },
      { kind: 'bytesN', n: 32 },
      { kind: 'udt', name: 'Asset' },
      { kind: 'primitive', name: 'bool' },
    ]);
    // All decoded shapes compare equal to themselves.
    for (const type of types.map(decodeSpecType)) {
      expect(sameSpecType(type, type)).toBe(true);
    }
  });
});

describe('decodeContractSpec', () => {
  it('decodes documentation, event formats and multiple spec sections', () => {
    const first = [
      structEntry('Account', [['owner', tAddress()]], 'struct doc'),
      unionEntry('Value', [{ name: 'Empty' }, { name: 'Tuple', types: [tU32()] }]),
      eventEntry(
        'batch',
        [
          { name: 'from', type: tAddress(), location: 'topic' },
          { name: 'count', type: tU32(), location: 'data' },
        ],
        { prefixTopics: ['batch'], dataFormat: 'vec', doc: 'event doc' },
      ),
      eventEntry('map_event', [], { dataFormat: 'map' }),
      eventEntry('single_event', [], {}),
    ];
    const second = [
      fnEntry(
        'complex',
        [
          ['map', tMap(tSymbol(), tU32())],
          ['tuple', tTuple(tU32())],
          ['result', tResult(tU32(), tU64())],
          ['bytes', tBytesN(32)],
          ['opt', tOpt(tUdt('Value'))],
          ['vec', tVec(tAddress())],
        ],
        [tResult(tU32(), tU32())],
        'fn doc',
      ),
    ];
    const wasm = moduleOf(
      customSection(
        'contractspecv0',
        first.flatMap((entry) => [...entry.toXDR()]),
      ),
      customSection(
        'contractspecv0',
        second.flatMap((entry) => [...entry.toXDR()]),
      ),
    );
    const result = decodeContractSpec(wasm);
    expect(result.error).toBeUndefined();
    expect(result.sections).toBe(2);
    expect(result.spec.structs[0]).toMatchObject({ name: 'Account', doc: 'struct doc' });
    expect(result.spec.events.map((event) => [event.name, event.dataFormat])).toEqual([
      ['batch', 'vec'],
      ['map_event', 'map'],
      ['single_event', 'single'],
    ]);
    expect(result.spec.events[0]).toMatchObject({
      prefixTopics: ['batch'],
      doc: 'event doc',
      params: [
        { name: 'from', location: 'topic' },
        { name: 'count', location: 'data' },
      ],
    });
    const complex = result.spec.functions[0];
    expect(complex?.doc).toBe('fn doc');
    expect(complex?.inputs.map((input) => input.type.kind)).toEqual([
      'map',
      'tuple',
      'result',
      'bytesN',
      'option',
      'vec',
    ]);
  });

  it('reports malformed WASM, missing sections and malformed XDR', () => {
    expect(decodeContractSpec(Buffer.from([1, 2, 3])).error).toContain('not a readable');
    expect(decodeContractSpec(moduleOf()).error).toContain('no contractspecv0 section found');
    const malformed = decodeContractSpec(
      moduleOf(customSection('contractspecv0', [0xff, 0xff, 0xff, 0xff])),
    );
    expect(malformed.sections).toBe(1);
    expect(malformed.error).toContain('not valid SCSpecEntry XDR');
    expect(malformed.spec.functions).toEqual([]);
  });

  it('accepts typed entries decoded before a malformed entry', () => {
    const valid = fnEntry('first', [], []);
    const wasm = moduleOf(
      customSection('contractspecv0', [...valid.toXDR(), 0xff, 0xff, 0xff, 0xff]),
    );
    const result = decodeContractSpec(wasm);
    expect(result.error).toContain('not valid SCSpecEntry XDR');
    expect(result.spec.functions.map((fn) => fn.name)).toEqual(['first']);
  });
});

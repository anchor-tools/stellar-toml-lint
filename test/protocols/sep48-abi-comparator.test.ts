import { describe, expect, it } from 'vitest';
import {
  SEP48_RULES,
  Sep48AbiComparator,
  canonicalAbi,
  canonicalJson,
  renderSep48Diff,
  sep48RuleIds,
  sep48Rules,
  type Sep48Abi,
} from '../../src/protocols/sep48AbiComparator.js';
import {
  enumEntry,
  errorEnumEntry,
  eventEntry,
  fnEntry,
  moduleOf,
  specWasm,
  structEntry,
  tAddress,
  tBytesN,
  tI128,
  tMap,
  tOpt,
  tResult,
  tSymbol,
  tTuple,
  tU32,
  tUdt,
  tVec,
  unionEntry,
} from './specTestHelpers.js';

function baseEntries() {
  return [
    structEntry(
      'Account',
      [
        ['owner', tAddress()],
        ['balance', tI128()],
      ],
      'An account',
    ),
    unionEntry(
      'Asset',
      [
        { name: 'Stellar', types: [tAddress()] },
        { name: 'Other', types: [tSymbol()] },
      ],
      'Asset kinds',
    ),
    enumEntry(
      'Status',
      [
        { name: 'Active', value: 0 },
        { name: 'Frozen', value: 1 },
      ],
      'Status values',
    ),
    errorEnumEntry(
      'TokenError',
      [
        { name: 'Unauthorized', value: 1 },
        { name: 'InsufficientBalance', value: 2 },
      ],
      'Errors',
    ),
    eventEntry(
      'transfer',
      [
        { name: 'from', type: tAddress(), location: 'topic' },
        { name: 'to', type: tAddress(), location: 'topic' },
        { name: 'amount', type: tI128(), location: 'data' },
      ],
      { prefixTopics: ['transfer'], dataFormat: 'single', doc: 'Transfer event' },
    ),
    fnEntry(
      'transfer',
      [
        ['from', tAddress()],
        ['to', tAddress()],
        ['amount', tI128()],
      ],
      [],
      'Moves tokens',
    ),
    fnEntry('balance', [['id', tAddress()]], [tI128()]),
  ];
}

const comparator = new Sep48AbiComparator();

function abi(entries = baseEntries()): Sep48Abi {
  const exported = comparator.exportAbi(specWasm(entries));
  expect(exported.error).toBeUndefined();
  return exported.abi as Sep48Abi;
}

function rules(diff: ReturnType<Sep48AbiComparator['compare']>): string[] {
  return diff.changes.map((change) => change.code);
}

describe('Sep48AbiComparator export', () => {
  it('decodes every spec entry kind into a canonical, stable JSON ABI', () => {
    const exported = comparator.exportAbi(specWasm(baseEntries()));
    expect(exported.error).toBeUndefined();
    expect(exported.json).toBeDefined();
    const parsed = JSON.parse(exported.json as string) as Sep48Abi;
    expect(Object.keys(parsed)).toEqual([
      'enums',
      'errorEnums',
      'events',
      'functions',
      'structs',
      'unions',
    ]);
    expect(parsed.functions.map((fn) => fn.name)).toEqual(['balance', 'transfer']);
    expect(parsed.functions.find((fn) => fn.name === 'transfer')?.doc).toBe('Moves tokens');
    expect(parsed.structs[0]).toEqual({
      name: 'Account',
      fields: [
        { name: 'owner', type: { kind: 'primitive', name: 'address' } },
        { name: 'balance', type: { kind: 'primitive', name: 'i128' } },
      ],
      doc: 'An account',
    });
    expect(parsed.unions[0]?.cases).toEqual([
      { name: 'Stellar', types: [{ kind: 'primitive', name: 'address' }] },
      { name: 'Other', types: [{ kind: 'primitive', name: 'symbol' }] },
    ]);
    expect(parsed.enums[0]?.cases).toEqual([
      { name: 'Active', value: 0 },
      { name: 'Frozen', value: 1 },
    ]);
    expect(parsed.errorEnums[0]?.cases[0]).toEqual({ name: 'Unauthorized', value: 1 });
    expect(parsed.events[0]).toMatchObject({
      name: 'transfer',
      prefixTopics: ['transfer'],
      dataFormat: 'single',
      doc: 'Transfer event',
    });

    const again = comparator.exportAbi(specWasm(baseEntries()));
    expect(again.json).toBe(exported.json);
  });

  it('handles void union cases and all composite type shapes', () => {
    const entries = [
      unionEntry('Value', [{ name: 'Empty' }, { name: 'Tuple', types: [tAddress()] }]),
      fnEntry(
        'complex',
        [
          ['map', tMap(tSymbol(), tU32())],
          ['tuple', tTuple(tU32(), tAddress())],
          ['result', tResult(tU32(), tSymbol())],
          ['bytes', tBytesN(32)],
          ['opt', tOpt(tUdt('Value'))],
          ['vec', tVec(tU32())],
        ],
        [tResult(tU32(), tU32())],
      ),
    ];
    const exported = comparator.exportAbi(specWasm(entries));
    const parsed = JSON.parse(exported.json as string) as Sep48Abi;
    expect(parsed.unions[0]?.cases.map((item) => [item.name, item.types.length])).toEqual([
      ['Empty', 0],
      ['Tuple', 1],
    ]);
    expect(parsed.functions[0]?.inputs.map((input) => input.type.kind)).toEqual([
      'map',
      'tuple',
      'result',
      'bytesN',
      'option',
      'vec',
    ]);
  });

  it('sorts object keys recursively in canonicalJson', () => {
    expect(canonicalJson({ b: 1, a: { d: 2, c: 3 } })).toBe(
      '{\n  "a": {\n    "c": 3,\n    "d": 2\n  },\n  "b": 1\n}',
    );
    expect(canonicalAbi(abi()).functions.map((fn) => fn.name)).toEqual(['balance', 'transfer']);
  });

  it('reports invalid WASM and a missing spec section', () => {
    expect(comparator.exportAbi(Buffer.from([1, 2, 3])).error).toContain('not a readable');
    expect(comparator.exportAbi(moduleOf()).error).toContain('contractspecv0');
    expect(comparator.exportAbi(specWasm([]).subarray(0, 8)).error).toContain('contractspecv0');
    const malformed = specWasm([]);
    const broken = Buffer.concat([malformed, Buffer.from([0, 10, 0x61])]);
    expect(comparator.exportAbi(broken).error).toBeDefined();
  });
});

describe('Sep48AbiComparator diff', () => {
  it('reports no changes as compatible and patch', () => {
    const diff = comparator.compare(abi(), abi());
    expect(diff.changes).toEqual([]);
    expect(diff.recommendedBump).toBe('patch');
    expect(diff.compatible).toBe(true);
    expect(renderSep48Diff(diff)).toContain('no changes');
  });

  it('classifies additive functions and docs as non-breaking minor changes', () => {
    const next = abi();
    next.functions.push({ name: 'mint', inputs: [], outputs: [] });
    const nextFn = next.functions.find((fn) => fn.name === 'balance');
    if (nextFn !== undefined) nextFn.doc = 'Returns a balance';
    const diff = comparator.compare(abi(), next);
    expect(rules(diff).sort()).toEqual(['added-function', 'updated-doc']);
    expect(diff.breaking).toEqual([]);
    expect(diff.nonBreaking).toHaveLength(2);
    expect(diff.recommendedBump).toBe('minor');
    expect(diff.compatible).toBe(true);
    expect(renderSep48Diff(diff)).toContain('recommended bump: minor');
  });

  it('classifies doc-only changes as patch', () => {
    const next = abi();
    const fn = next.functions.find((item) => item.name === 'transfer');
    if (fn !== undefined) fn.doc = 'Moves tokens safely';
    const diff = comparator.compare(abi(), next);
    expect(rules(diff)).toEqual(['updated-doc']);
    expect(diff.recommendedBump).toBe('patch');
  });

  it('classifies removed and changed functions as breaking major changes', () => {
    const removed = abi();
    removed.functions = removed.functions.filter((fn) => fn.name !== 'balance');
    const removedDiff = comparator.compare(abi(), removed);
    expect(rules(removedDiff)).toContain('removed-function');
    expect(removedDiff.recommendedBump).toBe('major');
    expect(removedDiff.compatible).toBe(false);
    expect(renderSep48Diff(removedDiff)).toContain('BREAKING CHANGES DETECTED');

    const changedType = abi();
    const transfer = changedType.functions.find((fn) => fn.name === 'transfer');
    if (transfer !== undefined)
      transfer.inputs[2] = { name: 'amount', type: { kind: 'primitive', name: 'u64' } };
    expect(rules(comparator.compare(abi(), changedType))).toContain('changed-argument-type');

    const reordered = abi();
    const reorderedFn = reordered.functions.find((fn) => fn.name === 'transfer');
    if (reorderedFn !== undefined) {
      const [first, second] = reorderedFn.inputs;
      reorderedFn.inputs = [second!, first!, reorderedFn.inputs[2]!];
    }
    expect(rules(comparator.compare(abi(), reordered))).toContain('changed-argument-order');

    const wrongArity = abi();
    const arityFn = wrongArity.functions.find((fn) => fn.name === 'transfer');
    if (arityFn !== undefined)
      arityFn.inputs.push({ name: 'memo', type: { kind: 'primitive', name: 'string' } });
    expect(rules(comparator.compare(abi(), wrongArity))).toContain('changed-arguments');

    const wrongReturn = abi();
    const returnFn = wrongReturn.functions.find((fn) => fn.name === 'balance');
    if (returnFn !== undefined) returnFn.outputs = [{ kind: 'primitive', name: 'u32' }];
    expect(rules(comparator.compare(abi(), wrongReturn))).toContain('changed-return-type');
  });

  it('classifies struct changes as breaking', () => {
    const added = abi();
    added.structs.push({ name: 'Extra', fields: [] });
    expect(rules(comparator.compare(abi(), added))).toContain('added-struct');
    expect(comparator.compare(abi(), added).recommendedBump).toBe('minor');

    const removed = abi();
    removed.structs = [];
    expect(rules(comparator.compare(abi(), removed))).toContain('removed-struct');

    const fields = abi();
    const account = fields.structs.find((item) => item.name === 'Account');
    if (account !== undefined) {
      account.fields = [
        { name: 'balance', type: { kind: 'primitive', name: 'u64' } },
        { name: 'extra', type: { kind: 'primitive', name: 'u32' } },
      ];
    }
    const fieldCodes = rules(comparator.compare(abi(), fields));
    expect(fieldCodes).toContain('removed-field');
    expect(fieldCodes).toContain('added-field');
    expect(fieldCodes).toContain('changed-field-type');

    const reorderedFields = abi();
    const reorderedAccount = reorderedFields.structs.find((item) => item.name === 'Account');
    if (reorderedAccount !== undefined) {
      reorderedAccount.fields = [
        { name: 'balance', type: { kind: 'primitive', name: 'i128' } },
        { name: 'owner', type: { kind: 'primitive', name: 'address' } },
      ];
    }
    expect(rules(comparator.compare(abi(), reorderedFields))).toEqual(['reordered-fields']);

    const doc = abi();
    const docAccount = doc.structs.find((item) => item.name === 'Account');
    if (docAccount !== undefined) docAccount.doc = 'Updated';
    expect(rules(comparator.compare(abi(), doc))).toEqual(['updated-doc']);

    const plain = abi();
    const plainAccount = plain.structs.find((item) => item.name === 'Account');
    if (plainAccount !== undefined) delete plainAccount.doc;
    const addedDoc = comparator.compare(plain, abi());
    expect(rules(addedDoc)).toContain('updated-doc');
    expect(addedDoc.breaking).toEqual([]);
  });

  it('classifies union changes', () => {
    const added = abi();
    added.unions.push({ name: 'Extra', cases: [] });
    expect(rules(comparator.compare(abi(), added))).toContain('added-union');

    const removed = abi();
    removed.unions = [];
    expect(rules(comparator.compare(abi(), removed))).toContain('removed-union');

    const cases = abi();
    const asset = cases.unions.find((item) => item.name === 'Asset');
    if (asset !== undefined) {
      asset.cases = [
        { name: 'New', types: [] },
        { name: 'Stellar', types: [{ kind: 'primitive', name: 'u32' }] },
      ];
    }
    const codes = rules(comparator.compare(abi(), cases));
    expect(codes).toContain('removed-case');
    expect(codes).toContain('added-case');
    expect(codes).toContain('changed-case-type');

    const oneCase = abi();
    const oneAsset = oneCase.unions.find((item) => item.name === 'Asset');
    if (oneAsset !== undefined) oneAsset.cases = [oneAsset.cases[0]!];
    expect(rules(comparator.compare(abi(), oneCase))).toEqual(['removed-case']);

    const reorderedCases = abi();
    const reorderedAsset = reorderedCases.unions.find((item) => item.name === 'Asset');
    if (reorderedAsset !== undefined) {
      reorderedAsset.cases = [
        { name: 'Other', types: [{ kind: 'primitive', name: 'symbol' }] },
        { name: 'Stellar', types: [{ kind: 'primitive', name: 'address' }] },
      ];
    }
    expect(rules(comparator.compare(abi(), reorderedCases))).toEqual(['reordered-cases']);

    const doc = abi();
    const docAsset = doc.unions.find((item) => item.name === 'Asset');
    if (docAsset !== undefined) docAsset.doc = 'Changed';
    expect(rules(comparator.compare(abi(), doc))).toEqual(['updated-doc']);
  });

  it('classifies enum and error enum changes', () => {
    const addedEnum = abi();
    addedEnum.enums.push({ name: 'Extra', cases: [] });
    expect(rules(comparator.compare(abi(), addedEnum))).toContain('added-enum');

    const removedEnum = abi();
    removedEnum.enums = [];
    expect(rules(comparator.compare(abi(), removedEnum))).toContain('removed-enum');

    const changedEnum = abi();
    const status = changedEnum.enums.find((item) => item.name === 'Status');
    if (status !== undefined) {
      status.cases = [
        { name: 'Frozen', value: 1 },
        { name: 'Paused', value: 7 },
      ];
      status.doc = 'Changed';
    }
    const enumCodes = rules(comparator.compare(abi(), changedEnum));
    expect(enumCodes).toContain('removed-case');
    expect(enumCodes).toContain('added-case');
    expect(enumCodes).toContain('updated-doc');

    const valueChanged = abi();
    const frozen = valueChanged.enums.find((item) => item.name === 'Status')?.cases[1];
    if (frozen !== undefined) frozen.value = 5;
    expect(rules(comparator.compare(abi(), valueChanged))).toContain('changed-case-value');

    const addedErrorEnum = abi();
    addedErrorEnum.errorEnums.push({ name: 'Extra', cases: [] });
    expect(rules(comparator.compare(abi(), addedErrorEnum))).toContain('added-error-enum');
    const removedErrorEnum = abi();
    removedErrorEnum.errorEnums = [];
    expect(rules(comparator.compare(abi(), removedErrorEnum))).toContain('removed-error-enum');

    const changedErrors = abi();
    const errors = changedErrors.errorEnums.find((item) => item.name === 'TokenError');
    if (errors !== undefined) {
      errors.cases = [
        { name: 'Unauthorized', value: 3 },
        { name: 'NewError', value: 9 },
      ];
      errors.doc = 'Changed';
    }
    const errorCodes = rules(comparator.compare(abi(), changedErrors));
    expect(errorCodes).toContain('changed-case-value');
    expect(errorCodes).toContain('removed-error-code');
    expect(errorCodes).toContain('added-error-code');
    expect(errorCodes).toContain('updated-doc');
  });

  it('classifies event changes', () => {
    const added = abi();
    added.events.push({ name: 'mint', prefixTopics: ['mint'], params: [], dataFormat: 'single' });
    expect(rules(comparator.compare(abi(), added))).toContain('added-event');

    const removed = abi();
    removed.events = [];
    expect(rules(comparator.compare(abi(), removed))).toContain('removed-event');

    const changed = abi();
    const transfer = changed.events.find((item) => item.name === 'transfer');
    if (transfer !== undefined) {
      transfer.prefixTopics = ['Transfer'];
      transfer.dataFormat = 'map';
      transfer.params = [
        { name: 'from', type: { kind: 'primitive', name: 'address' }, location: 'topic' },
      ];
      transfer.doc = 'Changed';
    }
    const codes = rules(comparator.compare(abi(), changed));
    expect(codes).toContain('changed-event');
    expect(codes).toContain('updated-doc');

    const docOnly = abi();
    const docEvent = docOnly.events.find((item) => item.name === 'transfer');
    if (docEvent !== undefined) docEvent.doc = 'New doc';
    expect(rules(comparator.compare(abi(), docOnly))).toEqual(['updated-doc']);
  });

  it('compares WASM binaries and reports unreadable inputs', () => {
    const oldWasm = specWasm(baseEntries());
    const nextEntries = baseEntries();
    nextEntries.push(fnEntry('mint', [], []));
    const newWasm = specWasm(nextEntries);
    const result = comparator.compareWasm(oldWasm, newWasm);
    expect(result.error).toBeUndefined();
    expect(result.diff?.recommendedBump).toBe('minor');

    expect(comparator.compareWasm(Buffer.from([1, 2, 3]), newWasm).error).toContain('old contract');
    expect(comparator.compareWasm(oldWasm, Buffer.from([1, 2, 3])).error).toContain('new contract');
  });

  it('keeps rule definitions inert and exposes rule metadata', () => {
    for (const rule of sep48Rules) expect(rule.run({} as never)).toBeUndefined();
    expect(sep48RuleIds).toContain(SEP48_RULES.breakingChange);
  });
});

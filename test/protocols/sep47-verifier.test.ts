import { describe, expect, it } from 'vitest';
import { xdr } from '@stellar/stellar-base';
import {
  SEP47_INTERFACE_SIGNATURES,
  SEP47_RULES,
  Sep47InterfaceVerifier,
  parseSep47Tags,
  renderSep47Report,
  sep47RuleIds,
  sep47Rules,
  verifySep47,
  type Sep47Result,
} from '../../src/protocols/sep47Verifier.js';
import {
  customSection,
  fnEntry,
  metaAndSpecWasm,
  moduleOf,
  sep41Entries,
  sep50Entries,
  specWasm,
  tAddress,
  tOpt,
  tU32,
  tU64,
  tUdt,
  tVec,
} from './specTestHelpers.js';

function sep40Entries(): xdr.ScSpecEntry[] {
  return [
    fnEntry('base', [], [tUdt('Asset')]),
    fnEntry('assets', [], [tVec(tUdt('Asset'))]),
    fnEntry('decimals', [], [tU32()]),
    fnEntry('resolution', [], [tU32()]),
    fnEntry(
      'price',
      [
        ['asset', tUdt('Asset')],
        ['timestamp', tU64()],
      ],
      [tOpt(tUdt('PriceData'))],
    ),
    fnEntry(
      'prices',
      [
        ['asset', tUdt('Asset')],
        ['records', tU32()],
      ],
      [tOpt(tVec(tUdt('PriceData')))],
    ),
    fnEntry('lastprice', [['asset', tUdt('Asset')]], [tOpt(tUdt('PriceData'))]),
  ];
}

function rules(result: Sep47Result): string[] {
  return result.diagnostics.map((diagnostic) => diagnostic.rule);
}

function removeFunctions(entries: xdr.ScSpecEntry[], names: string[]): xdr.ScSpecEntry[] {
  return entries.filter(
    (entry) =>
      entry.switch().name !== 'scSpecEntryFunctionV0' ||
      !names.includes(entry.functionV0().name().toString()),
  );
}

describe('parseSep47Tags', () => {
  it('parses comma-separated positive SEP numbers in order', () => {
    expect(parseSep47Tags('41,40,50')).toEqual({ seps: [41, 40, 50], errors: [] });
    expect(parseSep47Tags('7')).toEqual({ seps: [7], errors: [] });
  });

  it.each([
    ['', 'empty'],
    ['41,', 'empty entry'],
    ['41,,50', 'empty entry'],
    ['41, 40', 'whitespace'],
    ['041', 'leading zero'],
    ['41,41', 'more than once'],
    ['sep-41', 'not a positive integer'],
    ['0', 'not a positive integer'],
    ['-41', 'not a positive integer'],
    [`${'9'.repeat(400)},41`, 'too large'],
  ])('rejects %j (%s)', (value, fragment) => {
    const parsed = parseSep47Tags(value);
    expect(parsed.errors.join(' ')).toContain(fragment);
  });

  it('keeps valid trailing entries when an earlier entry is invalid', () => {
    const parsed = parseSep47Tags('41,abc,50');
    expect(parsed.seps).toEqual([41, 50]);
    expect(parsed.errors).toHaveLength(1);
  });
});

describe('Sep47InterfaceVerifier', () => {
  it('verifies a truthful SEP-41 declaration', () => {
    const wasm = metaAndSpecWasm([['sep', '41']], sep41Entries());
    const result = verifySep47(wasm);
    expect(rules(result)).toEqual([]);
    expect(result.ok).toBe(true);
    expect(result.declared).toEqual([41]);
    expect(result.checks).toEqual([
      { sep: 41, declared: true, implemented: true, missing: [], mismatched: [] },
    ]);
    expect(result.undeclared).toEqual([]);
  });

  it('cross-verifies SEP-40, SEP-45 and SEP-50 declarations together', () => {
    const entries = [
      ...sep40Entries(),
      fnEntry('web_auth_verify', [['payload', tU32()]], []),
      ...sep50Entries(),
    ];
    const wasm = metaAndSpecWasm([['sep', '40,45,50']], entries);
    const result = verifySep47(wasm);
    expect(result.ok).toBe(true);
    expect(result.declared).toEqual([40, 45, 50]);
    expect(result.checks.map((check) => [check.sep, check.implemented])).toEqual([
      [40, true],
      [45, true],
      [50, true],
    ]);
    expect(result.undeclared).toEqual([]);
  });

  it('flags phantom declarations for missing functions', () => {
    const wasm = metaAndSpecWasm(
      [['sep', '41']],
      removeFunctions(sep41Entries(), ['transfer', 'balance']),
    );
    const result = verifySep47(wasm);
    expect(result.ok).toBe(false);
    expect(rules(result)).toEqual([SEP47_RULES.phantomDeclaration]);
    expect(result.checks[0]?.missing).toEqual(['balance', 'transfer']);
    expect(result.diagnostics[0]?.message).toContain('missing balance, missing transfer');
  });

  it('flags phantom declarations for non-conforming signatures', () => {
    const entries = sep41Entries().map((entry) => {
      if (
        entry.switch().name === 'scSpecEntryFunctionV0' &&
        entry.functionV0().name().toString() === 'balance'
      ) {
        return fnEntry('balance', [['id', tAddress()]], [tU32()]);
      }
      if (
        entry.switch().name === 'scSpecEntryFunctionV0' &&
        entry.functionV0().name().toString() === 'transfer'
      ) {
        return fnEntry('transfer', [['from', tAddress()]], []);
      }
      if (
        entry.switch().name === 'scSpecEntryFunctionV0' &&
        entry.functionV0().name().toString() === 'total_supply'
      ) {
        return fnEntry('total_supply', [], [tU64()]);
      }
      return entry;
    });
    // Wrong argument count and wrong return type are both flagged.
    const result = verifySep47(metaAndSpecWasm([['sep', '41']], entries));
    expect(result.ok).toBe(false);
    expect(result.checks[0]?.mismatched).toEqual(['balance', 'total_supply', 'transfer']);
    expect(
      result.diagnostics.filter((diagnostic) => diagnostic.rule === SEP47_RULES.phantomDeclaration),
    ).toHaveLength(1);
  });

  it('accepts a void return encoded as scSpecTypeVoid and rejects a wrong output', () => {
    const entries = sep41Entries().map((entry) => {
      if (
        entry.switch().name === 'scSpecEntryFunctionV0' &&
        entry.functionV0().name().toString() === 'transfer'
      ) {
        return fnEntry(
          'transfer',
          [
            ['from', tAddress()],
            ['to', tAddress()],
            ['amount', xdr.ScSpecTypeDef.scSpecTypeI128()],
          ],
          [xdr.ScSpecTypeDef.scSpecTypeVoid()],
        );
      }
      return entry;
    });
    expect(verifySep47(metaAndSpecWasm([['sep', '41']], entries)).ok).toBe(true);

    const badOutput = sep41Entries().map((entry) => {
      if (
        entry.switch().name === 'scSpecEntryFunctionV0' &&
        entry.functionV0().name().toString() === 'name'
      ) {
        return fnEntry('name', [], [tU32()]);
      }
      return entry;
    });
    const result = verifySep47(metaAndSpecWasm([['sep', '41']], badOutput));
    expect(result.checks[0]?.mismatched).toEqual(['name']);
  });

  it('reports undeclared implementations and a missing sep tag', () => {
    const wasm = metaAndSpecWasm([['home_domain', 'example.com']], sep41Entries());
    const result = verifySep47(wasm);
    expect(result.ok).toBe(true);
    expect(rules(result)).toContain(SEP47_RULES.missingSep);
    expect(rules(result)).toContain(SEP47_RULES.undeclaredImplementation);
    expect(result.undeclared).toEqual([41]);
  });

  it('warns when there is no contractmetav0 section but still detects undeclared interfaces', () => {
    const result = verifySep47(specWasm(sep41Entries()));
    expect(rules(result)).toContain(SEP47_RULES.missingMetadata);
    expect(result.undeclared).toEqual([41]);
    expect(result.ok).toBe(true);
  });

  it('reports duplicate sep metadata entries', () => {
    const wasm = metaAndSpecWasm(
      [
        ['sep', '41'],
        ['sep', '41'],
      ],
      sep41Entries(),
    );
    const result = verifySep47(wasm);
    expect(result.ok).toBe(false);
    expect(rules(result)).toEqual([SEP47_RULES.duplicateSep]);
    expect(result.declared).toEqual([41]);
  });

  it('reports malformed sep tags while checking valid entries', () => {
    const wasm = metaAndSpecWasm([['sep', '041,41,41']], sep41Entries());
    const result = verifySep47(wasm);
    expect(result.ok).toBe(false);
    expect(rules(result).filter((rule) => rule === SEP47_RULES.malformedSep).length).toBe(2);
    expect(result.declared).toEqual([41]);
    expect(result.checks[0]?.implemented).toBe(true);
  });

  it('reports malformed contractmetav0 XDR without a missing-sep warning', () => {
    const wasm = moduleOf(
      customSection('contractmetav0', [0x00, 0x00, 0x00]),
      customSection(
        'contractspecv0',
        sep41Entries().flatMap((entry) => [...entry.toXDR()]),
      ),
    );
    const result = verifySep47(wasm);
    expect(result.ok).toBe(false);
    expect(rules(result)).toContain(SEP47_RULES.malformedMetadata);
    expect(rules(result)).not.toContain(SEP47_RULES.missingSep);
  });

  it('warns about unsupported SEP numbers', () => {
    const wasm = metaAndSpecWasm([['sep', '43']], sep41Entries());
    const result = verifySep47(wasm);
    expect(result.ok).toBe(true);
    expect(result.checks).toEqual([]);
    expect(rules(result)).toContain(SEP47_RULES.unsupportedSep);
    expect(rules(result)).toContain(SEP47_RULES.undeclaredImplementation);
  });

  it('reports an unreadable spec when contractmetav0 is valid', () => {
    const wasm = moduleOf(
      customSection('contractmetav0', [
        ...xdr.ScMetaEntry.scMetaV0(new xdr.ScMetaV0({ key: 'sep', val: '41' })).toXDR(),
      ]),
    );
    const result = verifySep47(wasm);
    expect(result.ok).toBe(false);
    expect(rules(result)).toContain(SEP47_RULES.specUnreadable);
  });

  it('reports invalid WASM as an error', () => {
    const result = verifySep47(Buffer.from([1, 2, 3, 4]));
    expect(result.ok).toBe(false);
    expect(rules(result)).toEqual([SEP47_RULES.invalidWasm]);
  });

  it('honours rule overrides', () => {
    const wasm = metaAndSpecWasm([['sep', '41']], removeFunctions(sep41Entries(), ['transfer']));
    const result = new Sep47InterfaceVerifier({
      rules: { [SEP47_RULES.phantomDeclaration]: 'off' },
    }).verify(wasm);
    expect(result.ok).toBe(true);
    expect(rules(result)).not.toContain(SEP47_RULES.phantomDeclaration);
  });

  it('renders a text report and registers inert rule definitions', () => {
    const result = verifySep47(metaAndSpecWasm([['sep', '41']], sep41Entries()));
    const text = renderSep47Report(result);
    expect(text).toContain('SEP-47 interface declaration check');
    expect(text).toContain('SEP-41: verified');
    expect(text).toContain('OK');

    const failing = renderSep47Report(
      verifySep47(metaAndSpecWasm([['sep', '41']], removeFunctions(sep41Entries(), ['balance']))),
    );
    expect(failing).toContain('NOT IMPLEMENTED');
    expect(failing).toContain('FAILED');

    const undeclaredReport = renderSep47Report(verifySep47(specWasm(sep41Entries())));
    expect(undeclaredReport).toContain('undeclared: SEP-41');

    const badSignature = sep41Entries().map((entry) =>
      entry.switch().name === 'scSpecEntryFunctionV0' &&
      entry.functionV0().name().toString() === 'balance'
        ? fnEntry('balance', [['id', tAddress()]], [tU32()])
        : entry,
    );
    expect(
      renderSep47Report(verifySep47(metaAndSpecWasm([['sep', '41']], badSignature))),
    ).toContain('bad signature: balance');
    expect(renderSep47Report(verifySep47(Buffer.from([1])))).toContain('declared: none');

    expect(SEP47_INTERFACE_SIGNATURES[40]?.length).toBe(7);
    for (const rule of sep47Rules) expect(rule.run({} as never)).toBeUndefined();
    expect(sep47RuleIds).toHaveLength(sep47Rules.length);
  });
});

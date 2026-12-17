import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { lint } from '../../src/lint.js';
import {
  ABI_STRUCTS,
  BindingContractError,
  braceBody,
  buildAbiContract,
  camelToSnake,
  compareContract,
  snakeToCamel,
  splitTopLevel,
  stripCComments,
  validateAbiValue,
  withFindings,
  type AbiContract,
} from '../../src/runtime/bindingContract.js';

/**
 * Reads a checked-in file with LF line endings. Windows checkouts use CRLF,
 * and the drift tests edit the text with `\n`-terminated patterns.
 */
const source = (path: string): string => readFileSync(path, 'utf8').replace(/\r\n/g, '\n');

const TYPES = source('src/types.ts');
const SAMPLE = JSON.parse(readFileSync('bindings/testdata/abi-sample.json', 'utf8'));
const contract = buildAbiContract(TYPES);

describe('buildAbiContract', () => {
  it('reads the enums and the serializable fields of src/types.ts', () => {
    expect(contract.enums).toContainEqual({
      name: 'Severity',
      values: ['error', 'warning', 'info'],
    });
    expect(contract.enums.find((e) => e.name === 'RuleCategory')?.values).toContain('sep12');

    const diagnostic = contract.structs.find((s) => s.name === 'Diagnostic');
    expect(diagnostic?.fields.map((f) => [f.name, f.optional])).toEqual([
      ['rule', false],
      ['severity', false],
      ['category', false],
      ['message', false],
      ['path', true],
      ['position', true],
      ['helpUri', true],
      ['suggestion', true],
      ['fix', true],
    ]);
  });

  it('leaves host-only LintOptions fields out of the ABI', () => {
    const options = contract.structs.find((s) => s.name === 'LintOptions');
    expect(options?.fields.map((f) => f.name)).toEqual(['domain', 'rules', 'strict']);
    expect(Object.keys(ABI_STRUCTS.LintOptions?.exclude ?? {})).toContain('semanticRules');
  });

  it('refuses a types file that lost an ABI type', () => {
    expect(() => buildAbiContract(TYPES.replace('export type Severity', 'type Sev'))).toThrow(
      BindingContractError,
    );
    expect(() =>
      buildAbiContract(TYPES.replace('export interface Fix {', 'export interface Repair {')),
    ).toThrow(/Fix interface/);
  });
});

describe('source helpers', () => {
  it('strips comments but keeps strings and line numbers', () => {
    const source = [
      "const a = 'it''s'; // trailing",
      '/* block',
      '   comment */ const url = "https://x//y";',
      "const t = 'x // kept as a TypeScript string'; // `tick",
      'let s = `raw // kept`;',
      '"esc\\"aped" // done',
    ].join('\n');
    const stripped = stripCComments(source);
    expect(stripped.split('\n')).toHaveLength(6);
    expect(stripped).not.toMatch(/trailing|block|comment|tick|done/);
    expect(stripped).toContain('"https://x//y"');
    expect(stripped).toContain("'x // kept as a TypeScript string'");
    expect(stripped).toContain('`raw // kept`');
    expect(stripped).toContain('"esc\\"aped"');
    // Offsets are preserved, so the comment becomes spaces.
    expect(stripCComments('x // no newline')).toBe(`x${' '.repeat(14)}`);
  });

  it("treats ' as a char literal or lifetime in Go and Rust", () => {
    const rust = [
      "fn f<'a>(x: &'a str) -> char { '\"' } // gone",
      "let q = '\\''; let n = '\\n'; // also gone",
      "let r = 'r'; // and this",
    ].join('\n');
    const stripped = stripCComments(rust, { singleQuote: 'char' });
    expect(stripped).not.toMatch(/gone|this/);
    expect(stripped).toContain("&'a str");
    expect(stripped).toContain("'\\''");
    expect(stripped).toContain("'r'");
    // In TypeScript mode the same lifetime would swallow the comment.
    expect(stripCComments(rust.split('\n')[0] as string)).not.toContain(' gone');
  });

  it('matches braces and splits only at the top level', () => {
    expect(braceBody('a { b { c } d } e', 2)).toBe(' b { c } d ');
    expect(braceBody('a { never closed', 2)).toBeUndefined();
    expect(
      splitTopLevel('a: Record<K, V>; f: (x) => y; s: "a;b"; t: `x;y`; e: "q\\"", ;', ';'),
    ).toEqual(['a: Record<K, V>', 'f: (x) => y', 's: "a;b"', 't: `x;y`', 'e: "q\\"",']);
  });

  it('tolerates truncated input', () => {
    expect(stripCComments('"abc\\')).toBe('"abc\\');
    expect(splitTopLevel('a; "b\\', ';')).toEqual(['a', '"b\\']);
    expect(buildAbiContract(`${TYPES}\nexport interface Truncated {\n  a: string;`)).toEqual(
      contract,
    );
  });

  it('converts between snake_case and camelCase', () => {
    expect(snakeToCamel('help_uri')).toBe('helpUri');
    expect(camelToSnake('checkNetwork')).toBe('check_network');
  });
});

describe('compareContract', () => {
  const tiny: AbiContract = {
    enums: [{ name: 'Severity', values: ['error', 'info'] }],
    structs: [
      {
        name: 'Result',
        fields: [
          { name: 'ok', optional: false, type: 'boolean' },
          { name: 'path', optional: true, type: 'string' },
        ],
      },
    ],
  };

  it('passes an identical binding', () => {
    expect(compareContract(tiny, tiny, { binding: 'x', file: 'x' })).toEqual({
      binding: 'x',
      file: 'x',
      ok: true,
      findings: [],
    });
  });

  it('reports every kind of drift, naming aliases', () => {
    const report = compareContract(
      tiny,
      {
        enums: [{ name: 'Severity', values: ['error', 'fatal'] }],
        structs: [
          {
            name: 'Report',
            fields: [
              { name: 'ok', optional: true, type: 'bool' },
              { name: 'extra', optional: false, type: 'bool' },
            ],
          },
        ],
      },
      { binding: 'rust', file: 'types.rs', aliases: { Result: 'Report' } },
    );
    expect(report.ok).toBe(false);
    expect(report.findings.map((f) => [f.kind, f.member])).toEqual([
      ['missing-enum-value', 'info'],
      ['extra-enum-value', 'fatal'],
      ['optionality', 'ok'],
      ['missing-field', 'path'],
      ['extra-field', 'extra'],
    ]);
    expect(report.findings[2]?.message).toBe(
      'Result (Report).ok is optional in the binding but required in src/types.ts.',
    );
  });

  it('reports missing types', () => {
    const report = compareContract(tiny, { enums: [], structs: [] }, { binding: 'go', file: 'f' });
    expect(report.findings.map((f) => f.kind)).toEqual(['missing-type', 'missing-type']);
    const required = compareContract(
      tiny,
      {
        enums: tiny.enums,
        structs: [
          {
            name: 'Result',
            fields: [
              { name: 'ok', optional: false, type: '' },
              { name: 'path', optional: false, type: '' },
            ],
          },
        ],
      },
      { binding: 'go', file: 'f' },
    );
    expect(required.findings[0]?.message).toContain('required in the binding but optional');
  });

  it('merges extra findings', () => {
    const clean = compareContract(tiny, tiny, { binding: 'x', file: 'x' });
    expect(withFindings(clean, []).ok).toBe(true);
    expect(withFindings(clean, [{ kind: 'binding-hygiene', type: 'x', message: 'm' }]).ok).toBe(
      false,
    );
  });
});

describe('JSON ABI round trip', () => {
  it('the golden sample is a valid request and result', () => {
    expect(validateAbiValue(contract, 'LintOptions', SAMPLE.request.options)).toEqual([]);
    expect(validateAbiValue(contract, 'LintResult', SAMPLE.result)).toEqual([]);
  });

  it('the golden sample exercises every field of every ABI struct', () => {
    const seen = new Map<string, Set<string>>();
    const note = (type: string, value: Record<string, unknown>): void => {
      const keys = seen.get(type) ?? new Set();
      for (const key of Object.keys(value)) keys.add(key);
      seen.set(type, keys);
    };
    note('LintOptions', SAMPLE.request.options);
    note('LintResult', SAMPLE.result);
    for (const diagnostic of SAMPLE.result.diagnostics) {
      note('Diagnostic', diagnostic);
      if (diagnostic.position) note('Position', diagnostic.position);
      if (diagnostic.fix) note('Fix', diagnostic.fix);
    }
    for (const struct of contract.structs) {
      expect([...(seen.get(struct.name) ?? [])].sort(), struct.name).toEqual(
        struct.fields.map((f) => f.name).sort(),
      );
    }
  });

  it("lint()'s real output survives JSON and stays inside the ABI", () => {
    for (const fixture of ['test/fixtures/valid.toml', 'test/fixtures/broken.toml']) {
      const result = lint(readFileSync(fixture, 'utf8'), { domain: 'example.com' });
      const wire = JSON.parse(JSON.stringify(result));
      expect(validateAbiValue(contract, 'LintResult', wire), fixture).toEqual([]);
      expect(wire.diagnostics).toEqual(result.diagnostics);
    }
  });

  it('describes values that break the contract', () => {
    expect(validateAbiValue(contract, 'Diagnostic[]', {})).toEqual([
      'Diagnostic[]: expected array, got object',
    ]);
    expect(
      validateAbiValue(contract, 'LintResult', {
        diagnostics: [{ rule: 1, severity: 'fatal', category: 'file', message: 'm', bogus: true }],
        ok: 'yes',
        counts: { error: 1, fatal: 2 },
      }),
    ).toEqual([
      'LintResult.diagnostics[0].rule: expected string, got number',
      'LintResult.diagnostics[0].severity: "fatal" is not a Severity',
      'LintResult.diagnostics[0]: "bogus" is not part of the Diagnostic ABI',
      'LintResult.ok: expected boolean, got string',
      'LintResult.counts: "fatal" is not a Severity',
    ]);
    expect(validateAbiValue(contract, 'Position', null)).toEqual([
      'Position: expected Position object, got null',
    ]);
    expect(validateAbiValue(contract, 'Record<Severity, number>', [])).toEqual([
      'Record<Severity, number>: expected object, got array',
    ]);
    expect(validateAbiValue(contract, 'Fix', {})).toEqual(['Fix: missing required "value"']);
    expect(validateAbiValue(contract, 'StellarToml', 42)).toEqual([]);
  });
});

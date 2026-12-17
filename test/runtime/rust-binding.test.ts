import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import {
  REQUIRED_DERIVES,
  RUST_TYPES_PATH,
  RustBindingParityVerifier,
  applyRenameAll,
  parseRustTypes,
  rustContract,
} from '../../src/runtime/rustBindingVerifier.js';

/**
 * Reads a checked-in file with LF line endings. Windows checkouts use CRLF,
 * and the drift tests edit the text with `\n`-terminated patterns.
 */
const source = (path: string): string => readFileSync(path, 'utf8').replace(/\r\n/g, '\n');

const TYPES = source('src/types.ts');
const RUST = source(RUST_TYPES_PATH);
const CARGO = source('bindings/rust/Cargo.toml');
const verifier = new RustBindingParityVerifier(TYPES);

describe('Rust binding parity', () => {
  it('the committed types.rs serializes exactly like src/types.ts', () => {
    const report = verifier.verify(RUST);
    expect(report.findings).toEqual([]);
    expect(report).toMatchObject({ ok: true, binding: 'rust', file: RUST_TYPES_PATH });
    // A Windows checkout has CRLF line endings on both sides.
    expect(
      new RustBindingParityVerifier(TYPES.replace(/\n/g, '\r\n')).verify(
        RUST.replace(/\n/g, '\r\n'),
      ).findings,
    ).toEqual([]);
  });

  it('applies rename_all and Option<_> the way serde does', () => {
    const items = parseRustTypes(RUST);
    const diagnostic = items.find((item) => item.name === 'Diagnostic');
    expect(diagnostic?.renameAll).toBe('camelCase');
    expect(diagnostic?.derives).toEqual([...REQUIRED_DERIVES]);
    expect(diagnostic?.members.find((m) => m.ident === 'help_uri')).toMatchObject({
      json: 'helpUri',
      optional: true,
    });
    expect(
      items.find((item) => item.name === 'RuleCategory')?.members.map((m) => m.json),
    ).toContain('sep12');
  });

  it('fails on a lost rename_all, a non-Option field, stale variants and a missing derive', () => {
    const drifted = RUST.replace(
      '#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]\n#[serde(rename_all = "camelCase")]\npub struct Diagnostic {',
      '#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]\npub struct Diagnostic {',
    )
      .replace(
        '    #[serde(default, skip_serializing_if = "Option::is_none")]\n    pub suggestion: Option<String>,',
        '    pub suggestion: String,',
      )
      .replace('    Info,\n', '')
      // `rename_all = "lowercase"` still maps GitOps to "gitops": not drift.
      .replace('    Gitops,\n', '    GitOps,\n    Legacy,\n');
    const report = verifier.verify(drifted, 'types.rs');
    expect(report.ok).toBe(false);
    expect(report.findings.map((f) => [f.kind, f.type, f.member])).toEqual([
      ['missing-enum-value', 'Severity', 'info'],
      ['extra-enum-value', 'RuleCategory', 'legacy'],
      ['missing-field', 'Diagnostic', 'helpUri'],
      ['optionality', 'Diagnostic', 'suggestion'],
      ['extra-field', 'Diagnostic', 'help_uri'],
      ['binding-hygiene', 'Diagnostic', 'Eq'],
    ]);
  });

  it('names LintReport as the Rust side of LintResult', () => {
    const report = verifier.verify(RUST.replace('pub struct LintReport', 'pub struct LintOutcome'));
    expect(report.findings).toEqual([
      expect.objectContaining({
        kind: 'missing-type',
        message: 'rust binding does not declare the LintResult (LintReport) type.',
      }),
    ]);
  });

  it('honours field and variant renames, defaults and skips', () => {
    const items = parseRustTypes(
      [
        '#[derive(serde::Serialize)]',
        '#[serde(rename_all = "SCREAMING_SNAKE_CASE")]',
        'pub enum Mode {',
        '    #[serde(rename = "first-mode")]',
        '    FirstMode,',
        '    SecondMode(u8),',
        '    #[serde(skip)]',
        '    Hidden,',
        '}',
        '#[derive(Debug)]',
        '#[serde(rename_all = "kebab-case", deny_unknown_fields)]',
        'pub struct Config<T> {',
        '    pub(crate) max_items: Vec<T>,',
        '    #[serde(default)]',
        '    pub batch_size: u32,',
        '    #[serde(rename = "URL", skip_serializing_if = "Option::is_none")]',
        '    pub url: std::option::Option<String>,',
        '    #[serde(skip_serializing)]',
        '    pub kept: bool,',
        '    #[serde(skip)]',
        '    pub cache: u8,',
        '}',
        'pub struct Unit;',
        'pub struct Tuple(u8);',
        '#[derive_more]',
        "pub struct Weird<'a> { some_macro!(), pub name: &'a str }",
        'pub enum Trailing { A, #[doc = "dangling"] }',
        'pub struct Open {',
      ].join('\n'),
    );
    expect(rustContract(items.slice(0, 2))).toEqual({
      enums: [{ name: 'Mode', values: ['first-mode', 'SECOND_MODE'] }],
      structs: [
        {
          name: 'Config',
          fields: [
            { name: 'max-items', optional: false, type: 'Vec<T>' },
            { name: 'batch-size', optional: true, type: 'u32' },
            { name: 'URL', optional: true, type: 'std::option::Option<String>' },
            { name: 'kept', optional: false, type: 'bool' },
          ],
        },
      ],
    });
    expect(items[0]?.derives).toEqual(['Serialize']);
    expect(items.find((item) => item.name === 'Weird')).toMatchObject({
      derives: [],
      members: [{ ident: 'name', json: 'name', optional: false, type: "&'a str" }],
    });
    expect(items.find((item) => item.name === 'Trailing')?.members.map((m) => m.json)).toEqual([
      'A',
    ]);
    expect(items.find((item) => item.name === 'Open')?.members).toEqual([]);
  });

  it('parses hostile attribute text in linear time (no ReDoS)', () => {
    // The inputs CodeQL reported against the previous, ambiguous pattern. At
    // this size that pattern would backtrack effectively forever.
    for (const hostile of ['#[' + '[[]]#['.repeat(50_000), '#[[]' + '[[]'.repeat(50_000)]) {
      const started = performance.now();
      expect(parseRustTypes(`${hostile}\npub struct After { pub ok: bool }`)).toEqual([
        expect.objectContaining({ name: 'After' }),
      ]);
      expect(performance.now() - started).toBeLessThan(1000);
    }
  });

  it('implements every serde rename_all rule', () => {
    expect(
      [
        'lowercase',
        'UPPERCASE',
        'camelCase',
        'PascalCase',
        'snake_case',
        'SCREAMING_SNAKE_CASE',
        'kebab-case',
        'SCREAMING-KEBAB-CASE',
        undefined,
      ].map((rule) => applyRenameAll('help_uri', rule)),
    ).toEqual([
      'help_uri',
      'HELP_URI',
      'helpUri',
      'HelpUri',
      'help_uri',
      'HELP_URI',
      'help-uri',
      'HELP-URI',
      'help_uri',
    ]);
    expect(applyRenameAll('HelpUri', 'snake_case')).toBe('help_uri');
  });
});

describe('Cargo.toml', () => {
  it('the committed manifest is publishable, Apache-2.0, serde + Wasmtime', () => {
    expect(verifier.checkManifest(CARGO)).toEqual([]);
  });

  it('reports every metadata problem', () => {
    expect(
      verifier
        .checkManifest('[package]\nname = "x"\nlicense = "MIT"\n[dependencies]\nserde = "1"\n')
        .map((f) => f.member),
    ).toEqual([
      'version',
      'edition',
      'description',
      'repository',
      'license',
      'serde',
      'serde_json',
      'wasmtime',
      'wasmtime-wasi',
    ]);
    expect(verifier.checkManifest('[package]\nname = "x"').map((f) => f.member)).toContain('serde');
    expect(verifier.checkManifest('[lib]\nname = "x"').map((f) => f.member)).toEqual(['package']);
    expect(verifier.checkManifest('= broken')[0]?.member).toBe('toml');
  });
});

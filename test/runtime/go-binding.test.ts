import { readFileSync, readdirSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import {
  GO_TYPES_PATH,
  goContract,
  goRequires,
  parseGoTypes,
  verifyGoBinding,
  verifyGoModule,
} from '../../src/runtime/goBindingVerifier.js';

/**
 * Reads a checked-in file with LF line endings. Windows checkouts use CRLF,
 * and the drift tests edit the text with `\n`-terminated patterns.
 */
const source = (path: string): string => readFileSync(path, 'utf8').replace(/\r\n/g, '\n');

const TYPES = source('src/types.ts');
const GO = source(GO_TYPES_PATH);
const GO_MOD = source('bindings/go/go.mod');
const GO_SOURCES = readdirSync('bindings/go')
  .filter((name) => name.endsWith('.go'))
  .map((name) => ({
    path: `bindings/go/${name}`,
    source: source(`bindings/go/${name}`),
  }));

describe('Go binding parity', () => {
  it('every json tag and enum constant in types.go matches src/types.ts', () => {
    const report = verifyGoBinding(TYPES, GO);
    expect(report.findings).toEqual([]);
    expect(report).toMatchObject({ ok: true, binding: 'go', file: GO_TYPES_PATH });
    // A Windows checkout has CRLF line endings on both sides.
    expect(
      verifyGoBinding(TYPES.replace(/\n/g, '\r\n'), GO.replace(/\n/g, '\r\n')).findings,
    ).toEqual([]);
    expect(verifyGoModule(GO_MOD.replace(/\n/g, '\r\n'), [])).toEqual([]);
  });

  it('reads omitempty as optional and pointer fields by their tag', () => {
    const diagnostic = parseGoTypes(GO).structs.find((s) => s.name === 'Diagnostic');
    expect(diagnostic?.fields.find((f) => f.goName === 'HelpURI')).toEqual({
      goName: 'HelpURI',
      goType: 'string',
      json: 'helpUri',
      omitempty: true,
    });
    expect(diagnostic?.fields.find((f) => f.goName === 'Position')?.goType).toBe('*Position');
  });

  it('fails on a renamed tag, a dropped omitempty, an untagged field and a stale constant', () => {
    const drifted = GO.replace('`json:"helpUri,omitempty"`', '`json:"help_uri,omitempty"`')
      .replace('`json:"suggestion,omitempty"`', '`json:"suggestion"`')
      .replace('Value string `json:"value"`', 'Value string')
      .replace('SeverityInfo    Severity = "info"', 'SeverityNotice  Severity = "notice"');
    const report = verifyGoBinding(TYPES, drifted, 'types.go');
    expect(report.ok).toBe(false);
    expect(report.findings.map((f) => [f.kind, f.type, f.member])).toEqual([
      ['missing-enum-value', 'Severity', 'info'],
      ['extra-enum-value', 'Severity', 'notice'],
      ['missing-field', 'Fix', 'value'],
      ['missing-field', 'Diagnostic', 'helpUri'],
      ['optionality', 'Diagnostic', 'suggestion'],
      ['extra-field', 'Diagnostic', 'help_uri'],
      ['binding-hygiene', 'Fix', 'Value'],
    ]);
    expect(report.findings.at(-1)?.message).toContain('would serialize as "Value"');
  });

  it('handles json:"-", empty names, omitzero and structs outside the ABI', () => {
    const types = parseGoTypes(
      [
        'type Kind string',
        'const KindA Kind = "a"',
        'type Internal struct {',
        '\tcache map[string]int',
        '\tSkipped string `json:"-"`',
        '\tDash    string `json:"-,"`',
        '\tPlain   string `json:",omitempty"`',
        '\tZero    int    `json:"zero,omitzero"`',
        '\tUntagged bool',
        '\tYAML    string `yaml:"y"`',
        '}',
        'type Broken struct {',
      ].join('\n'),
    );
    expect(types.enums).toEqual([{ name: 'Kind', values: ['a'] }]);
    expect(goContract(types).structs[0]?.fields).toEqual([
      { name: '-', optional: false, type: 'string' },
      { name: 'Plain', optional: true, type: 'string' },
      { name: 'zero', optional: true, type: 'int' },
    ]);
    expect(types.structs[1]).toEqual({ name: 'Broken', fields: [] });
  });
});

describe('verifyGoModule', () => {
  it('the committed module is pure Go + wazero', () => {
    expect(verifyGoModule(GO_MOD, GO_SOURCES)).toEqual([]);
    expect(goRequires(GO_MOD)).toContain('github.com/tetratelabs/wazero');
  });

  it('reads single-line and block requires', () => {
    expect(
      goRequires(
        'module m\n\nrequire github.com/tetratelabs/wazero v1.12.0 // pure Go\nrequire (\n\tgolang.org/x/sys v0.1.0 // indirect\n)\n',
      ),
    ).toEqual(['golang.org/x/sys', 'github.com/tetratelabs/wazero']);
  });

  it('flags missing directives, foreign dependencies and cgo', () => {
    const findings = verifyGoModule('require github.com/mattn/go-sqlite3 v1.14.0\n', [
      { path: 'a.go', source: 'package a\n\nimport "C"\n' },
      { path: 'b.go', source: 'package b\n\nimport (\n\t"fmt"\n\t"C"\n)\n' },
      {
        path: 'c.go',
        source: 'package c\n\n// import "C" in a comment is fine\nimport (\n\t"os"\n)\n',
      },
    ]);
    expect(findings.map((f) => [f.type, f.member])).toEqual([
      ['go.mod', 'module'],
      ['go.mod', 'go'],
      ['go.mod', 'github.com/tetratelabs/wazero'],
      ['go.mod', 'github.com/mattn/go-sqlite3'],
      ['a.go', 'cgo'],
      ['b.go', 'cgo'],
    ]);
  });
});

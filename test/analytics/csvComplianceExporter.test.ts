import { describe, expect, it } from 'vitest';
import {
  ASSET_COLUMNS,
  CsvComplianceExporter,
  DIAGNOSTIC_COLUMNS,
  VALIDATOR_COLUMNS,
  columnsFor,
  escapeCsvField,
  neutralizeFormula,
  parseColumnList,
  renderCell,
  serializeCsv,
} from '../../src/analytics/csvComplianceExporter.js';
import { lint } from '../../src/lint.js';
import type { Diagnostic, LintResult } from '../../src/types.js';

function diagnostic(overrides: Partial<Diagnostic> = {}): Diagnostic {
  return {
    rule: 'currencies/issuer-invalid',
    severity: 'error',
    category: 'currencies',
    message: 'Issuer is not valid',
    ...overrides,
  };
}

function result(diagnostics: Diagnostic[], parsed?: unknown): LintResult {
  return {
    diagnostics,
    ok: diagnostics.every((d) => d.severity !== 'error'),
    counts: {
      error: diagnostics.filter((d) => d.severity === 'error').length,
      warning: diagnostics.filter((d) => d.severity === 'warning').length,
      info: diagnostics.filter((d) => d.severity === 'info').length,
    },
    ...(parsed !== undefined ? { parsed: parsed as LintResult['parsed'] } : {}),
  };
}

/** Splits CSV text into records and fields, strictly by RFC 4180, to check the output. */
function parseCsv(text: string): string[][] {
  const rows: string[][] = [];
  let row: string[] = [];
  let field = '';
  let quoted = false;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i]!;
    if (quoted) {
      if (ch === '"' && text[i + 1] === '"') {
        field += '"';
        i++;
      } else if (ch === '"') {
        quoted = false;
      } else {
        field += ch;
      }
    } else if (ch === '"') {
      quoted = true;
    } else if (ch === ',') {
      row.push(field);
      field = '';
    } else if (ch === '\r' && text[i + 1] === '\n') {
      row.push(field);
      rows.push(row);
      row = [];
      field = '';
      i++;
    } else {
      field += ch;
    }
  }
  expect(quoted).toBe(false);
  return rows;
}

describe('RFC 4180 serialization', () => {
  it('leaves plain fields alone', () => {
    expect(escapeCsvField('plain text')).toBe('plain text');
    expect(escapeCsvField('')).toBe('');
  });

  it('quotes fields with commas, double quotes, CR or LF', () => {
    expect(escapeCsvField('a,b')).toBe('"a,b"');
    expect(escapeCsvField('line1\nline2')).toBe('"line1\nline2"');
    expect(escapeCsvField('line1\r\nline2')).toBe('"line1\r\nline2"');
    expect(escapeCsvField('carriage\rreturn')).toBe('"carriage\rreturn"');
  });

  it('doubles every embedded double quote', () => {
    expect(escapeCsvField('say "hi"')).toBe('"say ""hi"""');
    expect(escapeCsvField('"')).toBe('""""');
  });

  it('ends every record, including the last, with CRLF', () => {
    expect(
      serializeCsv([
        ['a', 'b'],
        ['c', 'd'],
      ]),
    ).toBe('a,b\r\nc,d\r\n');
  });

  it('round-trips awkward values through a strict parser', () => {
    const rows = [
      ['h1', 'h2', 'h3'],
      ['a,b', 'say "hi"', 'two\r\nlines'],
      ['', 'ünïcödé 日本語 🚀', 'trailing,'],
    ];
    expect(parseCsv(serializeCsv(rows))).toEqual(rows);
  });

  it('renders typed cells without going through text', () => {
    expect(renderCell(null)).toBe('');
    expect(renderCell(undefined)).toBe('');
    expect(renderCell(12)).toBe('12');
    expect(renderCell(-3)).toBe('-3'); // a number is data, not a formula
    expect(renderCell(Number.NaN)).toBe('');
    expect(renderCell(Number.POSITIVE_INFINITY)).toBe('');
    expect(renderCell(true)).toBe('true');
    expect(renderCell(false)).toBe('false');
  });
});

describe('formula-injection protection', () => {
  const vectors = [
    '=1+1',
    '=SUM(A1:A9)',
    "@SUM(1+1)*cmd|' /C calc'!A0",
    "+cmd|' /C calc'!A0",
    '-2+3',
    '=HYPERLINK("http://evil.example","click")',
    "=cmd|' /C calc'!A0",
    '\t=1+1',
    '\r=1+1',
    '+',
    '-',
    '=',
    '@',
  ];

  it.each(vectors)('neutralizes %j with a leading single quote', (vector) => {
    const safe = neutralizeFormula(vector);
    expect(safe).toBe(`'${vector}`);
    expect(safe.startsWith("'")).toBe(true);
    // The original data is intact after the guard.
    expect(safe.slice(1)).toBe(vector);
  });

  it.each(vectors)('never writes a formula trigger as the first character of %j', (vector) => {
    const cell = renderCell(vector);
    const content = cell.startsWith('"') ? cell.slice(1) : cell;
    expect(/^[=+\-@\t\r]/.test(content)).toBe(false);
  });

  it('leaves ordinary text, and text with a trigger later on, unchanged', () => {
    for (const text of [
      'hello',
      'a=1',
      'x+y',
      'user@example.org',
      'dash-ed',
      ' =1',
      "'quoted",
      '',
    ]) {
      expect(neutralizeFormula(text)).toBe(text);
    }
  });

  it('guards a cell that also needs RFC quoting, and keeps both layers', () => {
    expect(renderCell('=1,2')).toBe('"\'=1,2"');
    expect(renderCell('@say "x"')).toBe('"\'@say ""x"""');
    // After a strict parse the value is the guarded text, not a formula.
    expect(parseCsv(`${renderCell('=1,2')}\r\n`)[0]).toEqual(["'=1,2"]);
  });

  it('protects values that come from an untrusted stellar.toml end to end', () => {
    const toml = `
VERSION = "2.0.0"
NETWORK_PASSPHRASE = "Test SDF Network ; September 2015"
[DOCUMENTATION]
ORG_NAME = "=cmd|' /C calc'!A0"
[[CURRENCIES]]
code = "USD"
issuer = "GBBD47IF6LWK7P7MDEVSCWR7DPUWV3NY3DTQEVFL4NAT4AQH3ZLLFLA5"
name = "@SUM(1+1)"
desc = "+evil"
status = "live"
display_decimals = 2
`;
    const lintResult = lint(toml);
    const csv = new CsvComplianceExporter().export([{ file: 'stellar.toml', result: lintResult }], {
      table: 'assets',
    });
    const [header, row] = parseCsv(csv);
    const record = Object.fromEntries(header!.map((h, i) => [h, row![i]!]));
    expect(record.name).toBe("'@SUM(1+1)");
    expect(record.desc).toBe("'+evil");
    const everyCell = parseCsv(csv).flat();
    expect(everyCell.filter((c) => /^[=+\-@\t\r]/.test(c))).toEqual([]);
  });

  it('protects diagnostic messages that quote hostile values', () => {
    const csv = new CsvComplianceExporter().export([
      {
        file: '-evil.toml',
        result: result([diagnostic({ message: '=1+1', suggestion: '+cmd', path: '@x' })]),
      },
    ]);
    const [, row] = parseCsv(csv);
    expect(row).toContain("'-evil.toml");
    expect(row).toContain("'=1+1");
    expect(row).toContain("'+cmd");
    expect(row).toContain("'@x");
  });
});

describe('diagnostics table', () => {
  const sample = result([
    diagnostic({
      position: { line: 12, column: 3 },
      path: 'CURRENCIES[0].issuer',
      suggestion: 'Fix it',
    }),
    diagnostic({
      rule: 'general/info',
      severity: 'info',
      category: 'general',
      message: 'Note, with comma',
    }),
  ]);

  it('writes a header and one row per finding with typed line and column', () => {
    const csv = new CsvComplianceExporter().export([{ file: 'a.toml', result: sample }]);
    const rows = parseCsv(csv);
    expect(rows[0]).toEqual([...DIAGNOSTIC_COLUMNS]);
    expect(rows).toHaveLength(3);
    expect(rows[1]).toEqual([
      'a.toml',
      '12',
      '3',
      'error',
      'currencies/issuer-invalid',
      'currencies',
      'Issuer is not valid',
      'CURRENCIES[0].issuer',
      'Fix it',
    ]);
    expect(rows[2]?.slice(1, 3)).toEqual(['', '']); // no position
    expect(rows[2]?.[6]).toBe('Note, with comma');
    expect(csv.endsWith('\r\n')).toBe(true);
    expect(csv.startsWith('﻿')).toBe(false);
  });

  it('selects and orders columns', () => {
    const csv = new CsvComplianceExporter().export([{ file: 'a.toml', result: sample }], {
      columns: ['file', 'line', 'severity', 'rule', 'message'],
    });
    expect(parseCsv(csv)[0]).toEqual(['file', 'line', 'severity', 'rule', 'message']);
    expect(parseCsv(csv)[1]).toEqual([
      'a.toml',
      '12',
      'error',
      'currencies/issuer-invalid',
      'Issuer is not valid',
    ]);
    const reordered = new CsvComplianceExporter().export([{ file: 'a.toml', result: sample }], {
      columns: ['message', 'file'],
    });
    expect(parseCsv(reordered)[0]).toEqual(['message', 'file']);
  });

  it('adds a byte order mark on request, and only once', () => {
    const csv = new CsvComplianceExporter().export([{ file: 'a.toml', result: sample }], {
      bom: true,
    });
    expect(csv.startsWith('﻿file,')).toBe(true);
    expect(csv.indexOf('﻿', 1)).toBe(-1);
  });

  it('uses the constructor defaults unless an option overrides them', () => {
    const exporter = new CsvComplianceExporter({ bom: true, columns: ['rule'] });
    expect(exporter.export([{ file: 'a', result: sample }])).toBe(
      '﻿rule\r\ncurrencies/issuer-invalid\r\ngeneral/info\r\n',
    );
    expect(
      exporter.export([{ file: 'a', result: sample }], { bom: false, columns: ['file'] }),
    ).toBe('file\r\na\r\na\r\n');
  });

  it('writes only the header for a clean file', () => {
    expect(new CsvComplianceExporter().export([{ file: 'a', result: result([]) }])).toBe(
      `${DIAGNOSTIC_COLUMNS.join(',')}\r\n`,
    );
    expect(new CsvComplianceExporter().export([])).toBe(`${DIAGNOSTIC_COLUMNS.join(',')}\r\n`);
  });

  it('aggregates several files under one header', () => {
    const csv = new CsvComplianceExporter().export([
      { file: 'one.toml', result: sample },
      { file: 'two.toml', result: result([diagnostic({ message: 'second' })]) },
    ]);
    const rows = parseCsv(csv);
    expect(rows).toHaveLength(4);
    expect(rows.map((r) => r[0])).toEqual(['file', 'one.toml', 'one.toml', 'two.toml']);
  });
});

describe('column selection', () => {
  const exporter = new CsvComplianceExporter();

  it('lists every column of each table', () => {
    expect(columnsFor('diagnostics')).toBe(DIAGNOSTIC_COLUMNS);
    expect(columnsFor('assets')).toBe(ASSET_COLUMNS);
    expect(columnsFor('validators')).toBe(VALIDATOR_COLUMNS);
  });

  it('defaults to all columns for an empty list', () => {
    expect(exporter.resolveColumns('assets', [])).toEqual([...ASSET_COLUMNS]);
    expect(exporter.resolveColumns('validators')).toEqual([...VALIDATOR_COLUMNS]);
  });

  it('rejects an unknown column, naming the table and the choices', () => {
    expect(() => exporter.resolveColumns('diagnostics', ['file', 'nope'])).toThrow(
      /Unknown column "nope" for the diagnostics table\. Available: file, line/,
    );
    expect(() => exporter.resolveColumns('assets', ['line'])).toThrow(/assets table/);
  });

  it('rejects a repeated column', () => {
    expect(() => exporter.resolveColumns('diagnostics', ['file', 'file'])).toThrow(
      /listed more than once/,
    );
  });

  it('parses a comma list, trimming and dropping empty items', () => {
    expect(parseColumnList('file, line ,,severity,')).toEqual(['file', 'line', 'severity']);
    expect(parseColumnList('')).toEqual([]);
  });
});

describe('asset and validator tables', () => {
  const parsed = {
    CURRENCIES: [
      {
        code: 'USD',
        issuer: 'GAAA',
        status: 'live',
        name: 'US Dollar, tokenized',
        desc: 'Says "backed"',
        display_decimals: 2,
        is_asset_anchored: true,
        anchor_asset_type: 'fiat',
      },
      'not-an-object',
      { code: 'EUR', display_decimals: 'two', is_asset_anchored: 'yes' },
    ],
    VALIDATORS: [
      { ALIAS: 'v1', DISPLAY_NAME: 'Validator One', PUBLIC_KEY: 'GBBB', HOST: 'a.example:11625' },
      { ALIAS: 'v2', HISTORY: 'https://h.example/' },
      42,
    ],
  };
  const diagnostics = [
    diagnostic({ rule: 'currencies/issuer-invalid', path: 'CURRENCIES[0].issuer' }),
    diagnostic({ rule: 'currencies/code-case', severity: 'warning', path: 'CURRENCIES[0]' }),
    diagnostic({ rule: 'currencies/status', severity: 'warning', path: 'CURRENCIES[2].status' }),
    diagnostic({ rule: 'validators/host', category: 'validators', path: 'VALIDATORS[1].HOST' }),
    diagnostic({
      rule: 'validators/key',
      category: 'validators',
      path: 'VALIDATORS[10].PUBLIC_KEY',
    }),
    diagnostic({ rule: 'general/other', category: 'general' }),
  ];
  const input = [{ file: 'a.toml', result: result(diagnostics, parsed) }];

  it('writes one asset row per currency with its own findings', () => {
    const rows = parseCsv(new CsvComplianceExporter().export(input, { table: 'assets' }));
    expect(rows[0]).toEqual([...ASSET_COLUMNS]);
    expect(rows).toHaveLength(3); // header, USD, EUR; the non-object entry is skipped
    const usd = Object.fromEntries(rows[0]!.map((h, i) => [h, rows[1]![i]!]));
    expect(usd).toMatchObject({
      file: 'a.toml',
      code: 'USD',
      issuer: 'GAAA',
      status: 'live',
      name: 'US Dollar, tokenized',
      desc: 'Says "backed"',
      display_decimals: '2',
      is_asset_anchored: 'true',
      anchor_asset_type: 'fiat',
      errors: '1',
      warnings: '1',
      rules: 'currencies/code-case;currencies/issuer-invalid',
    });
    const eur = Object.fromEntries(rows[0]!.map((h, i) => [h, rows[2]![i]!]));
    expect(eur).toMatchObject({
      code: 'EUR',
      issuer: '',
      display_decimals: '',
      is_asset_anchored: '',
      errors: '0',
      warnings: '1',
    });
  });

  it('writes a validator compliance matrix', () => {
    const rows = parseCsv(new CsvComplianceExporter().export(input, { table: 'validators' }));
    expect(rows[0]).toEqual([...VALIDATOR_COLUMNS]);
    expect(rows).toHaveLength(3);
    const v1 = Object.fromEntries(rows[0]!.map((h, i) => [h, rows[1]![i]!]));
    const v2 = Object.fromEntries(rows[0]!.map((h, i) => [h, rows[2]![i]!]));
    expect(v1).toMatchObject({
      alias: 'v1',
      host: 'a.example:11625',
      compliant: 'true',
      errors: '0',
    });
    expect(v2).toMatchObject({
      alias: 'v2',
      history: 'https://h.example/',
      compliant: 'false',
      errors: '1',
      rules: 'validators/host',
    });
  });

  it('does not mix up VALIDATORS[1] with VALIDATORS[10]', () => {
    const rows = parseCsv(new CsvComplianceExporter().export(input, { table: 'validators' }));
    const v2 = Object.fromEntries(rows[0]!.map((h, i) => [h, rows[2]![i]!]));
    expect(v2.rules).not.toContain('validators/key');
  });

  it('writes only a header when the document has no currencies or validators', () => {
    const empty = [{ file: 'a', result: result([], {}) }];
    expect(new CsvComplianceExporter().export(empty, { table: 'assets' })).toBe(
      `${ASSET_COLUMNS.join(',')}\r\n`,
    );
    const unparsed = [{ file: 'a', result: result([]) }];
    expect(new CsvComplianceExporter().export(unparsed, { table: 'validators' })).toBe(
      `${VALIDATOR_COLUMNS.join(',')}\r\n`,
    );
  });

  it('writes only a header for the assets table when the file could not be parsed', () => {
    const unparsed = [{ file: 'a', result: result([]) }];
    expect(new CsvComplianceExporter().export(unparsed, { table: 'assets' })).toBe(
      `${ASSET_COLUMNS.join(',')}\r\n`,
    );
  });

  it('picks columns from the table that was asked for', () => {
    const csv = new CsvComplianceExporter().export(input, {
      table: 'assets',
      columns: ['code', 'errors'],
    });
    expect(parseCsv(csv)).toEqual([
      ['code', 'errors'],
      ['USD', '1'],
      ['EUR', '0'],
    ]);
  });
});

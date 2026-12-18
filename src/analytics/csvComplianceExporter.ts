/**
 * RFC 4180 CSV export of the compliance findings, safe to open in a spreadsheet.
 *
 * Compliance officers and bank partners read audit results in Excel or Google Sheets, but the
 * strings in a `stellar.toml` (`ORG_NAME`, a currency's `desc`, a validator's `DISPLAY_NAME`)
 * are written by whoever runs the anchor, and so is every diagnostic message that quotes
 * them. A cell that starts with `=`, `+`, `-` or `@` is run as a formula when the file is
 * opened, so a hostile value like `=HYPERLINK(...)` or `=cmd|' /C calc'!A0` would execute on
 * the reviewer's machine (CSV formula injection, OWASP).
 *
 * Two independent layers keep the output safe and correct:
 *
 * 1. {@link neutralizeFormula} prefixes a string cell that begins with `=`, `+`, `-`, `@`, a tab
 *    or a carriage return with a single quote, which spreadsheets treat as "text follows" and
 *    do not display. The value is otherwise unchanged. Numbers and booleans are written from
 *    their typed value, never from text, so a count of `-1` stays a number.
 * 2. {@link escapeCsvField} applies the RFC 4180 rules: a field that contains a comma, a double
 *    quote, CR or LF is wrapped in double quotes, and each embedded double quote is doubled.
 *    Records end with CRLF.
 *
 * The exporter produces three tables: `diagnostics` (one row per finding), `assets` (one row per
 * currency, with the findings that name it) and `validators` (a compliance matrix, one row per
 * validator). Several files can be exported together; every row carries its `file`.
 */
import type { Diagnostic, LintResult } from '../types.js';

export type CsvTable = 'diagnostics' | 'assets' | 'validators';

export const DIAGNOSTIC_COLUMNS = [
  'file',
  'line',
  'column',
  'severity',
  'rule',
  'category',
  'message',
  'path',
  'suggestion',
] as const;

export const ASSET_COLUMNS = [
  'file',
  'code',
  'issuer',
  'status',
  'name',
  'desc',
  'display_decimals',
  'is_asset_anchored',
  'anchor_asset_type',
  'errors',
  'warnings',
  'rules',
] as const;

export const VALIDATOR_COLUMNS = [
  'file',
  'alias',
  'display_name',
  'public_key',
  'host',
  'history',
  'errors',
  'warnings',
  'compliant',
  'rules',
] as const;

const TABLE_COLUMNS: Record<CsvTable, readonly string[]> = {
  diagnostics: DIAGNOSTIC_COLUMNS,
  assets: ASSET_COLUMNS,
  validators: VALIDATOR_COLUMNS,
};

/** Default column selection per table is every column, in the order above. */
export function columnsFor(table: CsvTable): readonly string[] {
  return TABLE_COLUMNS[table];
}

export type CsvCell = string | number | boolean | null | undefined;

export interface CsvInput {
  /** Name shown in the `file` column. */
  file: string;
  result: LintResult;
}

export interface CsvOptions {
  /** Which table to write. Defaults to `diagnostics`. */
  table?: CsvTable;
  /** Columns to write, in this order. Defaults to all of the table's columns. */
  columns?: readonly string[];
  /** Start the output with a UTF-8 byte order mark, which Excel needs to read UTF-8. */
  bom?: boolean;
}

/** Characters that make a spreadsheet read a cell as a formula (or that start a new row). */
const FORMULA_START = /^[=+\-@\t\r]/;

/**
 * Makes a string cell safe to open in a spreadsheet by prefixing a single quote when it begins
 * with a formula trigger. Every other string is returned unchanged.
 */
export function neutralizeFormula(value: string): string {
  return FORMULA_START.test(value) ? `'${value}` : value;
}

/**
 * Applies the RFC 4180 quoting rules to one field: quote it when it holds a comma, a double
 * quote, CR or LF, and double every embedded double quote.
 */
export function escapeCsvField(value: string): string {
  return /[",\r\n]/.test(value) ? `"${value.replace(/"/g, '""')}"` : value;
}

/**
 * Renders one cell. Strings are neutralized first and then quoted; numbers and booleans are
 * written from their typed value; `null` and `undefined` are empty.
 */
export function renderCell(cell: CsvCell): string {
  if (cell === null || cell === undefined) return '';
  if (typeof cell === 'number') return Number.isFinite(cell) ? String(cell) : '';
  if (typeof cell === 'boolean') return cell ? 'true' : 'false';
  return escapeCsvField(neutralizeFormula(cell));
}

/** Joins the rows with CRLF, as RFC 4180 requires, ending with a final CRLF. */
export function serializeCsv(rows: readonly (readonly CsvCell[])[]): string {
  return rows.map((row) => row.map(renderCell).join(',')).join('\r\n') + '\r\n';
}

const BOM = '﻿';

function asRecord(value: unknown): Record<string, unknown> | undefined {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : undefined;
}

function text(value: unknown): string | null {
  return typeof value === 'string' ? value : null;
}

function integer(value: unknown): number | null {
  return typeof value === 'number' && Number.isInteger(value) ? value : null;
}

function flag(value: unknown): boolean | null {
  return typeof value === 'boolean' ? value : null;
}

/** The diagnostics whose path points inside `PREFIX[index]`, e.g. `CURRENCIES[2].issuer`. */
function diagnosticsAt(
  diagnostics: readonly Diagnostic[],
  prefix: string,
  index: number,
): Diagnostic[] {
  const root = `${prefix}[${index}]`;
  return diagnostics.filter(
    (d) =>
      d.path !== undefined &&
      (d.path === root || d.path.startsWith(`${root}.`) || d.path.startsWith(`${root}[`)),
  );
}

function tally(diagnostics: readonly Diagnostic[]): {
  errors: number;
  warnings: number;
  rules: string;
} {
  return {
    errors: diagnostics.filter((d) => d.severity === 'error').length,
    warnings: diagnostics.filter((d) => d.severity === 'warning').length,
    rules: [...new Set(diagnostics.map((d) => d.rule))].sort().join(';'),
  };
}

type Row = Record<string, CsvCell>;

export class CsvComplianceExporter {
  constructor(private readonly defaults: CsvOptions = {}) {}

  /**
   * Writes the chosen table for all `inputs` as one CSV document, with a single header row.
   *
   * @throws when `columns` names a column the table does not have, or repeats one.
   */
  export(inputs: readonly CsvInput[], options: CsvOptions = {}): string {
    const table = options.table ?? this.defaults.table ?? 'diagnostics';
    const columns = this.resolveColumns(table, options.columns ?? this.defaults.columns);
    const rows = inputs.flatMap((input) => this.rows(table, input));
    const body = serializeCsv([columns, ...rows.map((row) => columns.map((c) => row[c]))]);
    return (options.bom ?? this.defaults.bom) === true ? `${BOM}${body}` : body;
  }

  /** Validates a column selection against a table and returns it. */
  resolveColumns(table: CsvTable, requested?: readonly string[]): string[] {
    const known = TABLE_COLUMNS[table];
    if (requested === undefined || requested.length === 0) return [...known];
    const seen = new Set<string>();
    for (const column of requested) {
      if (!known.includes(column)) {
        throw new Error(
          `Unknown column "${column}" for the ${table} table. Available: ${known.join(', ')}.`,
        );
      }
      if (seen.has(column)) throw new Error(`Column "${column}" is listed more than once.`);
      seen.add(column);
    }
    return [...requested];
  }

  private rows(table: CsvTable, input: CsvInput): Row[] {
    switch (table) {
      case 'diagnostics':
        return this.diagnosticRows(input);
      case 'assets':
        return this.assetRows(input);
      case 'validators':
        return this.validatorRows(input);
    }
  }

  private diagnosticRows({ file, result }: CsvInput): Row[] {
    return result.diagnostics.map((d) => ({
      file,
      line: d.position?.line ?? null,
      column: d.position?.column ?? null,
      severity: d.severity,
      rule: d.rule,
      category: d.category,
      message: d.message,
      path: d.path ?? null,
      suggestion: d.suggestion ?? null,
    }));
  }

  private assetRows({ file, result }: CsvInput): Row[] {
    const parsed = asRecord(result.parsed) ?? {};
    const currencies = Array.isArray(parsed.CURRENCIES) ? parsed.CURRENCIES : [];
    return currencies.flatMap((raw, index) => {
      const c = asRecord(raw);
      if (c === undefined) return [];
      const own = tally(diagnosticsAt(result.diagnostics, 'CURRENCIES', index));
      return [
        {
          file,
          code: text(c.code),
          issuer: text(c.issuer),
          status: text(c.status),
          name: text(c.name),
          desc: text(c.desc),
          display_decimals: integer(c.display_decimals),
          is_asset_anchored: flag(c.is_asset_anchored),
          anchor_asset_type: text(c.anchor_asset_type),
          errors: own.errors,
          warnings: own.warnings,
          rules: own.rules,
        },
      ];
    });
  }

  private validatorRows({ file, result }: CsvInput): Row[] {
    const parsed = asRecord(result.parsed) ?? {};
    const validators = Array.isArray(parsed.VALIDATORS) ? parsed.VALIDATORS : [];
    return validators.flatMap((raw, index) => {
      const v = asRecord(raw);
      if (v === undefined) return [];
      const own = tally(diagnosticsAt(result.diagnostics, 'VALIDATORS', index));
      return [
        {
          file,
          alias: text(v.ALIAS),
          display_name: text(v.DISPLAY_NAME),
          public_key: text(v.PUBLIC_KEY),
          host: text(v.HOST),
          history: text(v.HISTORY),
          errors: own.errors,
          warnings: own.warnings,
          compliant: own.errors === 0,
          rules: own.rules,
        },
      ];
    });
  }
}

/** Parses the `--columns a,b,c` argument: trimmed, empty items dropped. */
export function parseColumnList(value: string): string[] {
  return value
    .split(',')
    .map((c) => c.trim())
    .filter((c) => c !== '');
}

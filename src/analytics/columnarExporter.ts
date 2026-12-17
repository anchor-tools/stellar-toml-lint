/**
 * Columnar Apache Arrow JSON / batch serializer and SQL DDL exporter
 * for ecosystem-scale multi-domain stellar.toml batch analytics.
 *
 * 100% pure TypeScript — zero native C++ Arrow/Parquet bindings.
 */
import type { Diagnostic, LintResult } from '../types.js';

export type ArrowLogicalType = 'utf8' | 'int32' | 'float64' | 'boolean' | 'timestamp[ms, tz=UTC]';

export type AnalyticsTableName =
  'runs' | 'diagnostics' | 'currencies' | 'validators' | 'sep_endpoints';

export type SqlDialect = 'duckdb' | 'bigquery' | 'snowflake';

export interface ColumnFieldSchema {
  name: string;
  type: ArrowLogicalType;
  nullable: boolean;
}

export interface TableSchema {
  name: AnalyticsTableName;
  fields: readonly ColumnFieldSchema[];
}

export interface ColumnarBatch {
  schema: TableSchema;
  rowGroupIndex: number;
  rowCount: number;
  columns: Record<string, (string | number | boolean | null)[]>;
}

export interface BatchDomainReport {
  runId: string;
  domain: string;
  timestamp?: string;
  file?: string;
  readinessScore?: number;
  result: Pick<LintResult, 'diagnostics' | 'ok'>;
  parsed?: Record<string, unknown>;
}

export const ANALYTICS_SCHEMAS: Record<AnalyticsTableName, TableSchema> = {
  runs: {
    name: 'runs',
    fields: [
      { name: 'run_id', type: 'utf8', nullable: false },
      { name: 'domain', type: 'utf8', nullable: false },
      { name: 'file', type: 'utf8', nullable: true },
      { name: 'timestamp', type: 'timestamp[ms, tz=UTC]', nullable: false },
      { name: 'ok', type: 'boolean', nullable: false },
      { name: 'error_count', type: 'int32', nullable: false },
      { name: 'warning_count', type: 'int32', nullable: false },
      { name: 'info_count', type: 'int32', nullable: false },
      { name: 'readiness_score', type: 'float64', nullable: false },
    ],
  },
  diagnostics: {
    name: 'diagnostics',
    fields: [
      { name: 'run_id', type: 'utf8', nullable: false },
      { name: 'domain', type: 'utf8', nullable: false },
      { name: 'rule', type: 'utf8', nullable: false },
      { name: 'severity', type: 'utf8', nullable: false },
      { name: 'category', type: 'utf8', nullable: false },
      { name: 'message', type: 'utf8', nullable: false },
      { name: 'path', type: 'utf8', nullable: true },
      { name: 'line', type: 'int32', nullable: true },
      { name: 'column', type: 'int32', nullable: true },
    ],
  },
  currencies: {
    name: 'currencies',
    fields: [
      { name: 'run_id', type: 'utf8', nullable: false },
      { name: 'domain', type: 'utf8', nullable: false },
      { name: 'code', type: 'utf8', nullable: true },
      { name: 'issuer', type: 'utf8', nullable: true },
      { name: 'status', type: 'utf8', nullable: true },
      { name: 'display_decimals', type: 'int32', nullable: true },
      { name: 'is_asset_anchored', type: 'boolean', nullable: true },
      { name: 'anchor_asset_type', type: 'utf8', nullable: true },
    ],
  },
  validators: {
    name: 'validators',
    fields: [
      { name: 'run_id', type: 'utf8', nullable: false },
      { name: 'domain', type: 'utf8', nullable: false },
      { name: 'alias', type: 'utf8', nullable: true },
      { name: 'display_name', type: 'utf8', nullable: true },
      { name: 'public_key', type: 'utf8', nullable: true },
      { name: 'host', type: 'utf8', nullable: true },
      { name: 'history', type: 'utf8', nullable: true },
    ],
  },
  sep_endpoints: {
    name: 'sep_endpoints',
    fields: [
      { name: 'run_id', type: 'utf8', nullable: false },
      { name: 'domain', type: 'utf8', nullable: false },
      { name: 'sep', type: 'utf8', nullable: false },
      { name: 'key', type: 'utf8', nullable: false },
      { name: 'url', type: 'utf8', nullable: false },
    ],
  },
};

const SEP_ENDPOINT_KEYS: ReadonlyArray<{ key: string; sep: string }> = [
  { key: 'FEDERATION_SERVER', sep: 'SEP-2' },
  { key: 'TRANSFER_SERVER', sep: 'SEP-6' },
  { key: 'WEB_AUTH_ENDPOINT', sep: 'SEP-10' },
  { key: 'KYC_SERVER', sep: 'SEP-12' },
  { key: 'TRANSFER_SERVER_SEP0024', sep: 'SEP-24' },
  { key: 'DIRECT_PAYMENT_SERVER', sep: 'SEP-31' },
  { key: 'ANCHOR_QUOTE_SERVER', sep: 'SEP-38' },
  { key: 'HORIZON_URL', sep: 'HORIZON' },
];

type FlatRow = Record<string, string | number | boolean | null>;

function strOrNull(v: unknown): string | null {
  return typeof v === 'string' ? v : null;
}

function intOrNull(v: unknown): number | null {
  return typeof v === 'number' && Number.isFinite(v) ? Math.trunc(v) : null;
}

function boolOrNull(v: unknown): boolean | null {
  return typeof v === 'boolean' ? v : null;
}

function defaultScore(diagnostics: readonly Diagnostic[]): number {
  let penalty = 0;
  for (const d of diagnostics) {
    if (d.severity === 'error') penalty += 15;
    else if (d.severity === 'warning') penalty += 5;
    else penalty += 1;
  }
  return Math.max(0, Math.min(100, 100 - penalty));
}

function mapSqlType(type: ArrowLogicalType, dialect: SqlDialect): string {
  switch (type) {
    case 'utf8':
      return dialect === 'bigquery' ? 'STRING' : 'VARCHAR';
    case 'int32':
      return dialect === 'bigquery' ? 'INT64' : 'INTEGER';
    case 'float64':
      return dialect === 'bigquery' ? 'FLOAT64' : dialect === 'snowflake' ? 'FLOAT' : 'DOUBLE';
    case 'boolean':
      return dialect === 'bigquery' ? 'BOOL' : 'BOOLEAN';
    case 'timestamp[ms, tz=UTC]':
      return dialect === 'snowflake'
        ? 'TIMESTAMP_TZ'
        : dialect === 'bigquery'
          ? 'TIMESTAMP'
          : 'TIMESTAMPTZ';
  }
}

function quoteIdentifier(name: string, dialect: SqlDialect): string {
  if (dialect === 'bigquery') return `\`${name.replace(/`/g, '')}\``;
  return `"${name.replace(/"/g, '""')}"`;
}

export class ColumnarAnalyticsExporter {
  private readonly rowGroupSize: number;

  constructor(options: { rowGroupSize?: number } = {}) {
    const size = options.rowGroupSize ?? 1000;
    if (!Number.isInteger(size) || size <= 0) {
      throw new Error(`rowGroupSize must be a positive integer, got ${size}`);
    }
    this.rowGroupSize = size;
  }

  getSchemas(): Record<AnalyticsTableName, TableSchema> {
    return ANALYTICS_SCHEMAS;
  }

  /**
   * Flatten a single domain lint report into relational rows across all 5 tables.
   */
  flattenReport(report: BatchDomainReport): Record<AnalyticsTableName, FlatRow[]> {
    const diagnostics = report.result.diagnostics;
    let errorCount = 0;
    let warningCount = 0;
    let infoCount = 0;

    const diagRows: FlatRow[] = diagnostics.map((d) => {
      if (d.severity === 'error') errorCount += 1;
      else if (d.severity === 'warning') warningCount += 1;
      else infoCount += 1;

      return {
        run_id: report.runId,
        domain: report.domain,
        rule: d.rule,
        severity: d.severity,
        category: d.category,
        message: d.message,
        path: d.path ?? null,
        line: d.position?.line ?? null,
        column: d.position?.column ?? null,
      };
    });

    const timestampMs = report.timestamp ? Date.parse(report.timestamp) : Date.now();
    const runRows: FlatRow[] = [
      {
        run_id: report.runId,
        domain: report.domain,
        file: report.file ?? null,
        timestamp: Number.isFinite(timestampMs) ? timestampMs : Date.now(),
        ok: report.result.ok,
        error_count: errorCount,
        warning_count: warningCount,
        info_count: infoCount,
        readiness_score: report.readinessScore ?? defaultScore(diagnostics),
      },
    ];

    const parsed = report.parsed ?? {};
    const rawCurrencies = Array.isArray(parsed.CURRENCIES) ? parsed.CURRENCIES : [];
    const currencyRows: FlatRow[] = rawCurrencies
      .filter((c): c is Record<string, unknown> => typeof c === 'object' && c !== null)
      .map((c) => ({
        run_id: report.runId,
        domain: report.domain,
        code: strOrNull(c.code),
        issuer: strOrNull(c.issuer),
        status: strOrNull(c.status),
        display_decimals: intOrNull(c.display_decimals),
        is_asset_anchored: boolOrNull(c.is_asset_anchored),
        anchor_asset_type: strOrNull(c.anchor_asset_type),
      }));

    const rawValidators = Array.isArray(parsed.VALIDATORS) ? parsed.VALIDATORS : [];
    const validatorRows: FlatRow[] = rawValidators
      .filter((v): v is Record<string, unknown> => typeof v === 'object' && v !== null)
      .map((v) => ({
        run_id: report.runId,
        domain: report.domain,
        alias: strOrNull(v.ALIAS),
        display_name: strOrNull(v.DISPLAY_NAME),
        public_key: strOrNull(v.PUBLIC_KEY),
        host: strOrNull(v.HOST),
        history: strOrNull(v.HISTORY),
      }));

    const endpointRows: FlatRow[] = [];
    for (const { key, sep } of SEP_ENDPOINT_KEYS) {
      const val = parsed[key];
      if (typeof val === 'string' && val.trim().length > 0) {
        endpointRows.push({
          run_id: report.runId,
          domain: report.domain,
          sep,
          key,
          url: val,
        });
      }
    }

    return {
      runs: runRows,
      diagnostics: diagRows,
      currencies: currencyRows,
      validators: validatorRows,
      sep_endpoints: endpointRows,
    };
  }

  /**
   * Stream bounded columnar row groups over an arbitrary iterable of reports (O(1) memory per row group).
   */
  *streamRowGroups(reports: Iterable<BatchDomainReport>): Generator<ColumnarBatch> {
    const tableNames: AnalyticsTableName[] = [
      'runs',
      'diagnostics',
      'currencies',
      'validators',
      'sep_endpoints',
    ];
    const buffers: Record<AnalyticsTableName, FlatRow[]> = {
      runs: [],
      diagnostics: [],
      currencies: [],
      validators: [],
      sep_endpoints: [],
    };
    const groupIndices: Record<AnalyticsTableName, number> = {
      runs: 0,
      diagnostics: 0,
      currencies: 0,
      validators: 0,
      sep_endpoints: 0,
    };

    for (const report of reports) {
      const flattened = this.flattenReport(report);
      for (const table of tableNames) {
        const rows = flattened[table];
        for (const row of rows) {
          buffers[table].push(row);
          if (buffers[table].length >= this.rowGroupSize) {
            yield this.buildBatch(table, buffers[table], groupIndices[table]++);
            buffers[table] = [];
          }
        }
      }
    }

    for (const table of tableNames) {
      if (buffers[table].length > 0) {
        yield this.buildBatch(table, buffers[table], groupIndices[table]++);
        buffers[table] = [];
      }
    }
  }

  /**
   * Export a batch of reports into Arrow JSON columnar format grouped by table.
   */
  exportArrowJson(reports: Iterable<BatchDomainReport>): {
    format: 'arrow-json';
    version: string;
    schemas: Record<AnalyticsTableName, TableSchema>;
    batches: ColumnarBatch[];
  } {
    const batches = Array.from(this.streamRowGroups(reports));
    return {
      format: 'arrow-json',
      version: '1.0',
      schemas: ANALYTICS_SCHEMAS,
      batches,
    };
  }

  /**
   * Generate SQL DDL statements for DuckDB, BigQuery, or Snowflake.
   */
  generateDdl(dialect: SqlDialect): string {
    if (dialect !== 'duckdb' && dialect !== 'bigquery' && dialect !== 'snowflake') {
      throw new Error(`Unsupported SQL dialect: ${String(dialect)}`);
    }

    const statements: string[] = [];
    for (const schema of Object.values(ANALYTICS_SCHEMAS)) {
      const cols = schema.fields.map((f) => {
        const sqlType = mapSqlType(f.type, dialect);
        const notNull = f.nullable ? '' : ' NOT NULL';
        return `  ${quoteIdentifier(f.name, dialect)} ${sqlType}${notNull}`;
      });
      const tableIdent = quoteIdentifier(schema.name, dialect);
      statements.push(`CREATE TABLE IF NOT EXISTS ${tableIdent} (\n${cols.join(',\n')}\n);`);
    }
    return `${statements.join('\n\n')}\n`;
  }

  private buildBatch(
    table: AnalyticsTableName,
    rows: FlatRow[],
    rowGroupIndex: number,
  ): ColumnarBatch {
    const schema = ANALYTICS_SCHEMAS[table];
    const columns: Record<string, (string | number | boolean | null)[]> = {};
    for (const field of schema.fields) {
      columns[field.name] = rows.map((r) => (r[field.name] === undefined ? null : r[field.name]!));
    }
    return {
      schema,
      rowGroupIndex,
      rowCount: rows.length,
      columns,
    };
  }
}

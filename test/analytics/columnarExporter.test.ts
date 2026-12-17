import { describe, expect, it } from 'vitest';
import {
  ANALYTICS_SCHEMAS,
  ColumnarAnalyticsExporter,
  type BatchDomainReport,
} from '../../src/analytics/columnarExporter.js';

function makeSampleReport(index: number): BatchDomainReport {
  return {
    runId: `run-${index}`,
    domain: `anchor-${index}.example`,
    file: `anchor-${index}/stellar.toml`,
    timestamp: '2026-06-15T12:00:00.000Z',
    result: {
      ok: index % 2 === 0,
      diagnostics: [
        {
          rule: 'currencies/issuer-invalid',
          severity: 'error',
          category: 'currencies',
          message: 'Issuer must be a valid G... key',
          path: 'CURRENCIES[0].issuer',
          position: { line: 12, column: 3 },
        },
        {
          rule: 'documentation/org-logo',
          severity: 'warning',
          category: 'documentation',
          message: 'Missing ORG_LOGO',
        },
      ],
    },
    parsed: {
      FEDERATION_SERVER: `https://anchor-${index}.example/federation`,
      WEB_AUTH_ENDPOINT: `https://anchor-${index}.example/auth`,
      TRANSFER_SERVER_SEP0024: `https://anchor-${index}.example/sep24`,
      CURRENCIES: [
        {
          code: 'USDC',
          issuer: 'GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN',
          status: 'live',
          display_decimals: 2,
          is_asset_anchored: true,
          anchor_asset_type: 'fiat',
        },
        {
          code: 'EURC',
        },
      ],
      VALIDATORS: [
        {
          ALIAS: `val-${index}`,
          DISPLAY_NAME: `Validator ${index}`,
          PUBLIC_KEY: 'GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF',
          HOST: `val-${index}.example:11625`,
          HISTORY: `https://history-${index}.example/`,
        },
      ],
    },
  };
}

describe('ColumnarAnalyticsExporter', () => {
  it('validates rowGroupSize option', () => {
    expect(() => new ColumnarAnalyticsExporter({ rowGroupSize: 0 })).toThrow(/positive integer/);
    expect(() => new ColumnarAnalyticsExporter({ rowGroupSize: -10 })).toThrow(/positive integer/);
  });

  it('flattens nested reports losslessly across all 5 relational tables with null handling', () => {
    const exporter = new ColumnarAnalyticsExporter();
    expect(exporter.getSchemas()).toBe(ANALYTICS_SCHEMAS);

    const flat = exporter.flattenReport(makeSampleReport(1));
    expect(flat.runs).toHaveLength(1);
    expect(flat.runs[0]?.error_count).toBe(1);
    expect(flat.runs[0]?.warning_count).toBe(1);
    expect(flat.runs[0]?.info_count).toBe(0);
    expect(flat.runs[0]?.readiness_score).toBe(80);

    expect(flat.diagnostics).toHaveLength(2);
    expect(flat.diagnostics[0]?.line).toBe(12);
    expect(flat.diagnostics[1]?.path).toBeNull();
    expect(flat.diagnostics[1]?.line).toBeNull();

    expect(flat.currencies).toHaveLength(2);
    expect(flat.currencies[0]?.code).toBe('USDC');
    expect(flat.currencies[0]?.display_decimals).toBe(2);
    expect(flat.currencies[1]?.issuer).toBeNull();
    expect(flat.currencies[1]?.is_asset_anchored).toBeNull();

    expect(flat.validators).toHaveLength(1);
    expect(flat.validators[0]?.alias).toBe('val-1');

    expect(flat.sep_endpoints).toHaveLength(3);
    expect(flat.sep_endpoints.map((e) => e.sep)).toEqual(['SEP-2', 'SEP-10', 'SEP-24']);
  });

  it('streams bounded row groups across large synthetic batches', () => {
    const exporter = new ColumnarAnalyticsExporter({ rowGroupSize: 50 });

    function* generateReports(count: number): Generator<BatchDomainReport> {
      for (let i = 0; i < count; i++) {
        yield makeSampleReport(i);
      }
    }

    let runBatches = 0;
    let totalRunRows = 0;
    for (const batch of exporter.streamRowGroups(generateReports(250))) {
      expect(batch.rowCount).toBeLessThanOrEqual(50);
      if (batch.schema.name === 'runs') {
        runBatches += 1;
        totalRunRows += batch.rowCount;
      }
    }

    expect(runBatches).toBe(5);
    expect(totalRunRows).toBe(250);
  });

  it('exports Arrow JSON with schemas and batches', () => {
    const exporter = new ColumnarAnalyticsExporter({ rowGroupSize: 10 });
    const arrow = exporter.exportArrowJson([makeSampleReport(0), makeSampleReport(1)]);
    expect(arrow.format).toBe('arrow-json');
    expect(arrow.version).toBe('1.0');
    expect(Object.keys(arrow.schemas)).toEqual([
      'runs',
      'diagnostics',
      'currencies',
      'validators',
      'sep_endpoints',
    ]);
    expect(arrow.batches.length).toBe(5);
  });

  it('generates valid SQL DDL for duckdb, bigquery, and snowflake', () => {
    const exporter = new ColumnarAnalyticsExporter();

    const duckdb = exporter.generateDdl('duckdb');
    expect(duckdb).toContain('CREATE TABLE IF NOT EXISTS "runs"');
    expect(duckdb).toContain('"timestamp" TIMESTAMPTZ NOT NULL');
    expect(duckdb).toContain('"readiness_score" DOUBLE NOT NULL');

    const bigquery = exporter.generateDdl('bigquery');
    expect(bigquery).toContain('CREATE TABLE IF NOT EXISTS `runs`');
    expect(bigquery).toContain('`run_id` STRING NOT NULL');
    expect(bigquery).toContain('`ok` BOOL NOT NULL');
    expect(bigquery).toContain('`error_count` INT64 NOT NULL');

    const snowflake = exporter.generateDdl('snowflake');
    expect(snowflake).toContain('CREATE TABLE IF NOT EXISTS "sep_endpoints"');
    expect(snowflake).toContain('"timestamp" TIMESTAMP_TZ NOT NULL');
    expect(snowflake).toContain('"readiness_score" FLOAT NOT NULL');

    expect(() => exporter.generateDdl('postgres' as 'duckdb')).toThrow(/Unsupported SQL dialect/);
  });
});

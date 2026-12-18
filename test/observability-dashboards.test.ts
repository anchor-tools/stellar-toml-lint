import { describe, it, expect } from 'vitest';
import { readFile } from 'node:fs/promises';
import { parse as parseYaml } from 'yaml';
import {
  ObservabilityDashboardGenerator,
  PROMETHEUS_METRIC_NAME_RE,
  inspectManifest,
  isDashboardTarget,
  validateDatadogBundle,
  validateGrafanaDashboard,
  type GrafanaDashboard,
  type DatadogBundle,
} from '../src/generators/observabilityDashboards.js';
import { REQUIRED_ANCHOR_METRICS } from '../src/telemetry/prometheusValidator.js';

describe('ObservabilityDashboardGenerator', () => {
  it('inspects stellar.toml manifest for services, currencies, and validators', async () => {
    const validToml = await readFile('test/fixtures/valid.toml', 'utf8');
    const inv = inspectManifest(validToml);
    expect(inv.orgName).toBe('Example Anchor Ltd');
    expect(inv.services.length).toBeGreaterThanOrEqual(7);
    expect(inv.currencies.map((c) => c.code)).toContain('USDX');
    expect(inv.validators.map((v) => v.alias)).toEqual(['example-us', 'example-eu']);

    const emptyInv = inspectManifest({});
    expect(emptyInv.orgName).toBe('Stellar Anchor');
    expect(emptyInv.services).toEqual([]);
  });

  it('generates valid Grafana schema v39+ dashboard with non-overlapping grid and valid PromQL metrics', async () => {
    const validToml = await readFile('test/fixtures/valid.toml', 'utf8');
    const gen = new ObservabilityDashboardGenerator();
    const raw = gen.generate(validToml, 'grafana');
    const dash = JSON.parse(raw) as GrafanaDashboard;

    expect(dash.schemaVersion).toBeGreaterThanOrEqual(39);
    const validation = validateGrafanaDashboard(dash);
    expect(validation.ok).toBe(true);
    expect(validation.issues).toEqual([]);

    // Ensure required anchor metrics from prometheusValidator.ts appear in PromQL
    const allExprs = dash.panels.flatMap((p) => p.targets.map((t) => t.expr)).join('\n');
    for (const metric of REQUIRED_ANCHOR_METRICS) {
      expect(allExprs).toContain(metric);
      expect(PROMETHEUS_METRIC_NAME_RE.test(metric)).toBe(true);
    }
  });

  it('generates valid Datadog dashboard & monitors without hardcoded secrets', async () => {
    const validToml = await readFile('test/fixtures/valid.toml', 'utf8');
    const gen = new ObservabilityDashboardGenerator();
    const raw = gen.generate(validToml, 'datadog');
    const bundle = JSON.parse(raw) as DatadogBundle;

    const validation = validateDatadogBundle(bundle);
    expect(validation.ok).toBe(true);
    expect(bundle.monitors.length).toBe(4);
    expect(raw).not.toMatch(/api[_-]?key\s*[:=]\s*["'][a-z0-9]{16,}/i);
  });

  it('generates valid OpenTelemetry Collector YAML pipeline with env-var OTLP endpoint', async () => {
    const validToml = await readFile('test/fixtures/valid.toml', 'utf8');
    const gen = new ObservabilityDashboardGenerator();
    const yamlStr = gen.generate(validToml, 'otel-collector');

    const parsed = parseYaml(yamlStr) as Record<string, unknown>;
    expect(parsed).toHaveProperty('receivers');
    expect(parsed).toHaveProperty('processors');
    expect(parsed).toHaveProperty('exporters');
    expect(parsed).toHaveProperty('service');
    expect(yamlStr).toContain('${env:OTEL_EXPORTER_OTLP_ENDPOINT}');

    // Minimal manifest fallback target
    const minimalYaml = gen.generate('', 'otel-collector');
    expect(minimalYaml).toContain('localhost:9090');
  });

  it('detects duplicate IDs, out-of-bounds, and overlapping coordinates in validators', () => {
    expect(isDashboardTarget('grafana')).toBe(true);
    expect(isDashboardTarget('unknown')).toBe(false);

    const badGrafana: GrafanaDashboard = {
      schemaVersion: 30,
      uid: 'bad',
      title: 'Bad',
      tags: [],
      timezone: 'utc',
      editable: true,
      refresh: '30s',
      panels: [
        { id: 0, title: 'Zero', type: 'stat', gridPos: { x: 0, y: 0, w: 12, h: 6 }, targets: [] },
        { id: 1, title: 'A', type: 'stat', gridPos: { x: 0, y: 0, w: 12, h: 6 }, targets: [] },
        { id: 1, title: 'Dup', type: 'stat', gridPos: { x: 20, y: 0, w: 12, h: 6 }, targets: [] },
      ],
    };
    const gRes = validateGrafanaDashboard(badGrafana);
    expect(gRes.ok).toBe(false);
    expect(gRes.issues.length).toBeGreaterThanOrEqual(4);

    const badDd: DatadogBundle = {
      dashboard: {
        title: 'Bad',
        description: '',
        layout_type: 'free',
        widgets: [
          {
            id: 0,
            layout: { x: 0, y: 0, width: 6, height: 4 },
            definition: { title: 'Zero', type: 'query_value', requests: [] },
          },
          {
            id: 1,
            layout: { x: 0, y: 0, width: 6, height: 4 },
            definition: { title: 'A', type: 'query_value', requests: [] },
          },
          {
            id: 1,
            layout: { x: 2, y: 0, width: 6, height: 4 },
            definition: { title: 'Dup', type: 'query_value', requests: [] },
          },
        ],
      },
      monitors: [],
    };
    const dRes = validateDatadogBundle(badDd);
    expect(dRes.ok).toBe(false);
    expect(dRes.issues.length).toBeGreaterThanOrEqual(3);
  });
});

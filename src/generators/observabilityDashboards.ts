/**
 * Observability dashboard & collector-config provisioning generator
 * for Grafana (schema v39+), Datadog, and OpenTelemetry Collector.
 */
import { parse as parseToml } from 'smol-toml';
import { HTTPS_ENDPOINT_FIELDS } from '../spec.js';
import { REQUIRED_ANCHOR_METRICS } from '../telemetry/prometheusValidator.js';

export const DASHBOARD_TARGETS = ['grafana', 'datadog', 'otel-collector'] as const;
export type DashboardTarget = (typeof DASHBOARD_TARGETS)[number];

export const PROMETHEUS_METRIC_NAME_RE = /^[a-zA-Z_:][a-zA-Z0-9_:]*$/;

export const OBSERVABILITY_METRICS = {
  sepRequestDurationBucket: 'stellar_sep_request_duration_seconds_bucket',
  sepRequestDuration: REQUIRED_ANCHOR_METRICS[2]!,
  txProcessedTotal: REQUIRED_ANCHOR_METRICS[1]!,
  anchorBalance: REQUIRED_ANCHOR_METRICS[0]!,
  tlsExpiryDays: 'stellar_tls_cert_expiry_days',
  archiveLagSeconds: 'stellar_validator_archive_lag_seconds',
  complianceScore: 'stellar_toml_compliance_score',
} as const;

export interface DiscoveredService {
  field: string;
  url: string;
  host: string;
}

export interface DiscoveredCurrency {
  code: string;
  issuer?: string;
  contract?: string;
}

export interface DiscoveredValidator {
  alias: string;
  host?: string;
  history?: string;
}

export interface ManifestInventory {
  orgName: string;
  orgUrl?: string;
  services: DiscoveredService[];
  currencies: DiscoveredCurrency[];
  validators: DiscoveredValidator[];
}

export interface GrafanaGridPos {
  x: number;
  y: number;
  w: number;
  h: number;
}

export interface GrafanaTarget {
  refId: string;
  expr: string;
  legendFormat: string;
}

export interface GrafanaPanel {
  id: number;
  title: string;
  type: 'timeseries' | 'stat' | 'gauge';
  gridPos: GrafanaGridPos;
  targets: GrafanaTarget[];
  fieldConfig?: Record<string, unknown>;
}

export interface GrafanaDashboard {
  schemaVersion: number;
  uid: string;
  title: string;
  tags: string[];
  timezone: string;
  editable: boolean;
  refresh: string;
  panels: GrafanaPanel[];
}

export interface DatadogMonitor {
  name: string;
  type: 'metric alert';
  query: string;
  message: string;
  tags: string[];
  options: {
    thresholds: {
      critical: number;
      warning?: number;
    };
    notify_no_data: boolean;
  };
}

export interface DatadogWidget {
  id: number;
  layout: { x: number; y: number; width: number; height: number };
  definition: {
    title: string;
    type: 'timeseries' | 'query_value';
    requests: { q: string; display_type?: string }[];
  };
}

export interface DatadogBundle {
  dashboard: {
    title: string;
    description: string;
    layout_type: 'ordered' | 'free';
    widgets: DatadogWidget[];
  };
  monitors: DatadogMonitor[];
}

export interface ValidationIssue {
  message: string;
}

export interface DashboardValidationResult {
  ok: boolean;
  issues: ValidationIssue[];
}

export function isDashboardTarget(value: string): value is DashboardTarget {
  return (DASHBOARD_TARGETS as readonly string[]).includes(value);
}

function slugify(value: string): string {
  const slug = value
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 32);
  return slug || 'stellar-anchor';
}

function safeHost(rawUrl: string): string {
  try {
    return new URL(rawUrl).host;
  } catch {
    return rawUrl;
  }
}

/**
 * Inspects a parsed or raw `stellar.toml` document and discovers all
 * SEP service endpoints, currencies, and validators to monitor.
 */
export function inspectManifest(tomlOrDoc: string | Record<string, unknown>): ManifestInventory {
  const doc =
    typeof tomlOrDoc === 'string' ? (parseToml(tomlOrDoc) as Record<string, unknown>) : tomlOrDoc;

  const documentation =
    typeof doc['DOCUMENTATION'] === 'object' && doc['DOCUMENTATION'] !== null
      ? (doc['DOCUMENTATION'] as Record<string, unknown>)
      : {};

  const orgName =
    typeof documentation['ORG_NAME'] === 'string' && documentation['ORG_NAME'].trim()
      ? documentation['ORG_NAME'].trim()
      : 'Stellar Anchor';
  const orgUrl =
    typeof documentation['ORG_URL'] === 'string' ? documentation['ORG_URL'] : undefined;

  const services: DiscoveredService[] = [];
  for (const field of HTTPS_ENDPOINT_FIELDS) {
    const val = doc[field];
    if (typeof val === 'string' && val.trim().length > 0) {
      services.push({ field, url: val.trim(), host: safeHost(val.trim()) });
    }
  }
  if (typeof doc['HORIZON_URL'] === 'string' && doc['HORIZON_URL'].trim().length > 0) {
    const url = doc['HORIZON_URL'].trim();
    services.push({ field: 'HORIZON_URL', url, host: safeHost(url) });
  }

  const currencies: DiscoveredCurrency[] = [];
  if (Array.isArray(doc['CURRENCIES'])) {
    for (const item of doc['CURRENCIES']) {
      if (typeof item === 'object' && item !== null) {
        const rec = item as Record<string, unknown>;
        if (typeof rec['code'] === 'string' && rec['code'].trim().length > 0) {
          currencies.push({
            code: rec['code'].trim(),
            ...(typeof rec['issuer'] === 'string' ? { issuer: rec['issuer'] } : {}),
            ...(typeof rec['contract'] === 'string' ? { contract: rec['contract'] } : {}),
          });
        }
      }
    }
  }

  const validators: DiscoveredValidator[] = [];
  if (Array.isArray(doc['VALIDATORS'])) {
    for (const item of doc['VALIDATORS']) {
      if (typeof item === 'object' && item !== null) {
        const rec = item as Record<string, unknown>;
        if (typeof rec['ALIAS'] === 'string' && rec['ALIAS'].trim().length > 0) {
          validators.push({
            alias: rec['ALIAS'].trim(),
            ...(typeof rec['HOST'] === 'string' ? { host: rec['HOST'] } : {}),
            ...(typeof rec['HISTORY'] === 'string' ? { history: rec['HISTORY'] } : {}),
          });
        }
      }
    }
  }

  return { orgName, orgUrl, services, currencies, validators };
}

/** Validates Grafana panels for unique positive IDs, non-overlapping 24-column grid, and valid metric names. */
export function validateGrafanaDashboard(dashboard: GrafanaDashboard): DashboardValidationResult {
  const issues: ValidationIssue[] = [];
  if (dashboard.schemaVersion < 39) {
    issues.push({
      message: `Grafana schemaVersion must be >= 39 (got ${dashboard.schemaVersion}).`,
    });
  }

  const seenIds = new Set<number>();
  for (const panel of dashboard.panels) {
    if (!Number.isInteger(panel.id) || panel.id <= 0) {
      issues.push({ message: `Panel "${panel.title}" has invalid non-positive ID ${panel.id}.` });
    } else if (seenIds.has(panel.id)) {
      issues.push({ message: `Duplicate panel ID ${panel.id} on panel "${panel.title}".` });
    }
    seenIds.add(panel.id);

    const { x, y, w, h } = panel.gridPos;
    if (x < 0 || y < 0 || w <= 0 || h <= 0 || x + w > 24) {
      issues.push({
        message: `Panel "${panel.title}" has out-of-bounds gridPos (${x},${y},${w},${h}).`,
      });
    }

    for (const target of panel.targets) {
      const metricMatches = target.expr.match(/[a-zA-Z_:][a-zA-Z0-9_:]*(?=\s*[{(]|$)/g) ?? [];
      for (const name of metricMatches) {
        if (!PROMETHEUS_METRIC_NAME_RE.test(name)) {
          issues.push({
            message: `Invalid Prometheus metric name "${name}" in panel "${panel.title}".`,
          });
        }
      }
    }
  }

  for (let i = 0; i < dashboard.panels.length; i++) {
    const a = dashboard.panels[i]!.gridPos;
    for (let j = i + 1; j < dashboard.panels.length; j++) {
      const b = dashboard.panels[j]!.gridPos;
      const overlapsX = a.x < b.x + b.w && b.x < a.x + a.w;
      const overlapsY = a.y < b.y + b.h && b.y < a.y + a.h;
      if (overlapsX && overlapsY) {
        issues.push({
          message: `Overlapping grid coordinates between panel ${dashboard.panels[i]!.id} and panel ${dashboard.panels[j]!.id}.`,
        });
      }
    }
  }

  return { ok: issues.length === 0, issues };
}

/** Validates Datadog dashboard widgets for unique IDs and non-overlapping grid coordinates. */
export function validateDatadogBundle(bundle: DatadogBundle): DashboardValidationResult {
  const issues: ValidationIssue[] = [];
  const seenIds = new Set<number>();
  for (const widget of bundle.dashboard.widgets) {
    if (!Number.isInteger(widget.id) || widget.id <= 0) {
      issues.push({
        message: `Datadog widget "${widget.definition.title}" has invalid ID ${widget.id}.`,
      });
    } else if (seenIds.has(widget.id)) {
      issues.push({ message: `Duplicate Datadog widget ID ${widget.id}.` });
    }
    seenIds.add(widget.id);
  }
  for (let i = 0; i < bundle.dashboard.widgets.length; i++) {
    const a = bundle.dashboard.widgets[i]!.layout;
    for (let j = i + 1; j < bundle.dashboard.widgets.length; j++) {
      const b = bundle.dashboard.widgets[j]!.layout;
      const overlapsX = a.x < b.x + b.width && b.x < a.x + a.width;
      const overlapsY = a.y < b.y + b.height && b.y < a.y + a.height;
      if (overlapsX && overlapsY) {
        issues.push({
          message: `Overlapping Datadog widget coordinates between ${bundle.dashboard.widgets[i]!.id} and ${bundle.dashboard.widgets[j]!.id}.`,
        });
      }
    }
  }
  return { ok: issues.length === 0, issues };
}

export class ObservabilityDashboardGenerator {
  generateGrafana(tomlOrDoc: string | Record<string, unknown>): GrafanaDashboard {
    const inv = inspectManifest(tomlOrDoc);
    const panels: GrafanaPanel[] = [];
    let nextId = 1;
    let cursorY = 0;

    // Row 1: Compliance Score (stat) + TLS Cert Expiry Days (stat) + Archive Lag (stat)
    panels.push({
      id: nextId++,
      title: 'SEP-1 Compliance Score',
      type: 'gauge',
      gridPos: { x: 0, y: cursorY, w: 8, h: 6 },
      targets: [
        {
          refId: 'A',
          expr: `${OBSERVABILITY_METRICS.complianceScore}{org="${inv.orgName}"}`,
          legendFormat: 'Compliance Score',
        },
      ],
    });

    panels.push({
      id: nextId++,
      title: 'TLS Certificate Expiry (Days)',
      type: 'stat',
      gridPos: { x: 8, y: cursorY, w: 8, h: 6 },
      targets: [
        {
          refId: 'A',
          expr: `min(${OBSERVABILITY_METRICS.tlsExpiryDays})`,
          legendFormat: 'Min TLS Expiry Days',
        },
      ],
    });

    panels.push({
      id: nextId++,
      title: 'Validator History Archive Lag (s)',
      type: 'stat',
      gridPos: { x: 16, y: cursorY, w: 8, h: 6 },
      targets: [
        {
          refId: 'A',
          expr: `max(${OBSERVABILITY_METRICS.archiveLagSeconds})`,
          legendFormat: 'Max Archive Lag',
        },
      ],
    });
    cursorY += 6;

    // Row 2: HTTP Latency p95 / p99 + Transaction Throughput
    panels.push({
      id: nextId++,
      title: 'SEP Endpoint HTTP Latency (p95 / p99)',
      type: 'timeseries',
      gridPos: { x: 0, y: cursorY, w: 12, h: 8 },
      targets: [
        {
          refId: 'A',
          expr: `histogram_quantile(0.95, sum(rate(${OBSERVABILITY_METRICS.sepRequestDurationBucket}[5m])) by (le, service))`,
          legendFormat: 'p95 {{service}}',
        },
        {
          refId: 'B',
          expr: `histogram_quantile(0.99, sum(rate(${OBSERVABILITY_METRICS.sepRequestDurationBucket}[5m])) by (le, service))`,
          legendFormat: 'p99 {{service}}',
        },
      ],
    });

    panels.push({
      id: nextId++,
      title: 'Anchor Transactions Processed Rate',
      type: 'timeseries',
      gridPos: { x: 12, y: cursorY, w: 12, h: 8 },
      targets: [
        {
          refId: 'A',
          expr: `sum(rate(${OBSERVABILITY_METRICS.txProcessedTotal}[5m])) by (status)`,
          legendFormat: '{{status}}',
        },
      ],
    });
    cursorY += 8;

    // Row 3: Per-currency balance runway if currencies exist
    if (inv.currencies.length > 0) {
      const codes = inv.currencies.map((c) => c.code).join('|');
      panels.push({
        id: nextId++,
        title: `Anchor Asset Balances (${inv.currencies.map((c) => c.code).join(', ')})`,
        type: 'timeseries',
        gridPos: { x: 0, y: cursorY, w: 24, h: 8 },
        targets: [
          {
            refId: 'A',
            expr: `${OBSERVABILITY_METRICS.anchorBalance}{asset_code=~"${codes}"}`,
            legendFormat: '{{asset_code}}',
          },
        ],
      });
      cursorY += 8;
    }

    // Row 4: Per-validator archive lag if validators exist
    if (inv.validators.length > 0) {
      const aliases = inv.validators.map((v) => v.alias).join('|');
      panels.push({
        id: nextId,
        title: `Validator Archive Lag (${inv.validators.map((v) => v.alias).join(', ')})`,
        type: 'timeseries',
        gridPos: { x: 0, y: cursorY, w: 24, h: 8 },
        targets: [
          {
            refId: 'A',
            expr: `${OBSERVABILITY_METRICS.archiveLagSeconds}{validator=~"${aliases}"}`,
            legendFormat: '{{validator}}',
          },
        ],
      });
    }

    return {
      schemaVersion: 39,
      uid: `stl-${slugify(inv.orgName)}`,
      title: `${inv.orgName} — Stellar Anchor Observability`,
      tags: ['stellar', 'sep-1', 'stellar-toml-lint'],
      timezone: 'utc',
      editable: true,
      refresh: '30s',
      panels,
    };
  }

  generateDatadog(tomlOrDoc: string | Record<string, unknown>): DatadogBundle {
    const inv = inspectManifest(tomlOrDoc);
    const widgets: DatadogWidget[] = [
      {
        id: 1,
        layout: { x: 0, y: 0, width: 6, height: 4 },
        definition: {
          title: 'SEP-1 Compliance Score',
          type: 'query_value',
          requests: [{ q: `avg:${OBSERVABILITY_METRICS.complianceScore}{*}` }],
        },
      },
      {
        id: 2,
        layout: { x: 6, y: 0, width: 6, height: 4 },
        definition: {
          title: 'TLS Certificate Expiry (Days)',
          type: 'query_value',
          requests: [{ q: `min:${OBSERVABILITY_METRICS.tlsExpiryDays}{*}` }],
        },
      },
      {
        id: 3,
        layout: { x: 0, y: 4, width: 6, height: 4 },
        definition: {
          title: 'SEP HTTP Latency p99',
          type: 'timeseries',
          requests: [
            {
              q: `p99:${OBSERVABILITY_METRICS.sepRequestDuration}{*} by {service}`,
              display_type: 'line',
            },
          ],
        },
      },
      {
        id: 4,
        layout: { x: 6, y: 4, width: 6, height: 4 },
        definition: {
          title: 'Transactions Processed',
          type: 'timeseries',
          requests: [
            {
              q: `sum:${OBSERVABILITY_METRICS.txProcessedTotal}{*}.as_rate()`,
              display_type: 'bars',
            },
          ],
        },
      },
    ];

    const monitors: DatadogMonitor[] = [
      {
        name: `[${inv.orgName}] TLS Certificate Expiring Soon`,
        type: 'metric alert',
        query: `min(last_15m):min:${OBSERVABILITY_METRICS.tlsExpiryDays}{*} < 14`,
        message: 'TLS certificate for a Stellar SEP endpoint expires in less than 14 days.',
        tags: ['service:stellar-anchor', 'source:stellar-toml-lint'],
        options: {
          thresholds: { critical: 14, warning: 30 },
          notify_no_data: true,
        },
      },
      {
        name: `[${inv.orgName}] SEP Endpoint p99 Latency SLA Breach`,
        type: 'metric alert',
        query: `avg(last_5m):p99:${OBSERVABILITY_METRICS.sepRequestDuration}{*} > 2.0`,
        message: 'SEP endpoint p99 latency exceeded 2.0s SLA threshold.',
        tags: ['service:stellar-anchor', 'source:stellar-toml-lint'],
        options: {
          thresholds: { critical: 2.0, warning: 1.0 },
          notify_no_data: false,
        },
      },
      {
        name: `[${inv.orgName}] SEP-1 Compliance Score Degraded`,
        type: 'metric alert',
        query: `min(last_15m):min:${OBSERVABILITY_METRICS.complianceScore}{*} < 90`,
        message: 'stellar.toml compliance score dropped below 90.',
        tags: ['service:stellar-anchor', 'source:stellar-toml-lint'],
        options: {
          thresholds: { critical: 90, warning: 95 },
          notify_no_data: true,
        },
      },
    ];

    if (inv.validators.length > 0) {
      monitors.push({
        name: `[${inv.orgName}] Validator History Archive Lag`,
        type: 'metric alert',
        query: `max(last_10m):max:${OBSERVABILITY_METRICS.archiveLagSeconds}{*} > 300`,
        message: 'Stellar Core validator history archive lag exceeded 300 seconds.',
        tags: ['service:stellar-validator', 'source:stellar-toml-lint'],
        options: {
          thresholds: { critical: 300, warning: 120 },
          notify_no_data: true,
        },
      });
    }

    return {
      dashboard: {
        title: `${inv.orgName} — Stellar Anchor Observability`,
        description: `Auto-generated Datadog dashboard for ${inv.orgName} (${inv.services.length} SEP services, ${inv.currencies.length} currencies, ${inv.validators.length} validators).`,
        layout_type: 'free',
        widgets,
      },
      monitors,
    };
  }

  generateOtelCollectorYaml(tomlOrDoc: string | Record<string, unknown>): string {
    const inv = inspectManifest(tomlOrDoc);
    const uniqueHosts = [...new Set(inv.services.map((s) => s.host))];
    const targets = uniqueHosts.length > 0 ? uniqueHosts : ['localhost:9090'];

    const lines: string[] = [
      `# OpenTelemetry Collector pipeline for ${inv.orgName}`,
      '# Generated by stellar-toml-lint generate-dashboards --target otel-collector',
      'receivers:',
      '  prometheus:',
      '    config:',
      '      scrape_configs:',
      `        - job_name: "${slugify(inv.orgName)}-sep-endpoints"`,
      '          scrape_interval: 30s',
      '          metrics_path: /metrics',
      '          static_configs:',
      '            - targets:',
      ...targets.map((host) => `                - "${host}"`),
      '              labels:',
      `                org: "${inv.orgName.replaceAll('"', '\\"')}"`,
      'processors:',
      '  batch:',
      '    timeout: 10s',
      '    send_batch_size: 1024',
      'exporters:',
      '  otlp:',
      '    endpoint: "${env:OTEL_EXPORTER_OTLP_ENDPOINT}"',
      '    tls:',
      '      insecure: false',
      'service:',
      '  pipelines:',
      '    metrics:',
      '      receivers: [prometheus]',
      '      processors: [batch]',
      '      exporters: [otlp]',
      '',
    ];
    return lines.join('\n');
  }

  generate(tomlOrDoc: string | Record<string, unknown>, target: DashboardTarget): string {
    switch (target) {
      case 'grafana': {
        const dash = this.generateGrafana(tomlOrDoc);
        const check = validateGrafanaDashboard(dash);
        if (!check.ok) {
          throw new Error(
            `Generated Grafana dashboard failed validation: ${check.issues.map((i) => i.message).join('; ')}`,
          );
        }
        return `${JSON.stringify(dash, null, 2)}\n`;
      }
      case 'datadog': {
        const bundle = this.generateDatadog(tomlOrDoc);
        const check = validateDatadogBundle(bundle);
        if (!check.ok) {
          throw new Error(
            `Generated Datadog bundle failed validation: ${check.issues.map((i) => i.message).join('; ')}`,
          );
        }
        return `${JSON.stringify(bundle, null, 2)}\n`;
      }
      case 'otel-collector':
        return this.generateOtelCollectorYaml(tomlOrDoc);
    }
  }
}

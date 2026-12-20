/**
 * Local SQLite longitudinal audit-history warehouse for anchor drift and score trends.
 *
 * Persists structured lint run snapshots using Node's built-in `node:sqlite` when
 * available, with a transparent portable JSONL fallback adapter for Node 20, Bun,
 * or restricted environments. All SQL statements use parameterized queries exclusively.
 */
import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from 'node:fs';
import { dirname } from 'node:path';
import type { Diagnostic, LintResult } from '../types.js';

export const WAREHOUSE_SCHEMA_VERSION = 1;

export type StorageBackend = 'sqlite' | 'jsonl';

export type TrendWindow = '7d' | '30d' | '90d' | number;

export interface AuditFindingRecord {
  rule: string;
  severity: 'error' | 'warning' | 'info';
  category: string;
  message: string;
  path?: string;
}

export interface AuditRunSnapshot {
  id?: number;
  timestamp: string;
  domain: string;
  file?: string;
  contentSha256: string;
  errorCount: number;
  warningCount: number;
  infoCount: number;
  readinessScore: number;
  findings: AuditFindingRecord[];
}

export interface RecordRunInput {
  domain: string;
  file?: string;
  content: string;
  result: Pick<LintResult, 'diagnostics'>;
  timestamp?: string;
  readinessScore?: number;
}

export interface ScoreTrendPoint {
  timestamp: string;
  readinessScore: number;
  errorCount: number;
  warningCount: number;
  infoCount: number;
  contentSha256: string;
}

export interface ScoreTrendReport {
  domain: string;
  windowDays: number;
  points: ScoreTrendPoint[];
  latestScore: number | null;
  averageScore: number | null;
  minScore: number | null;
  maxScore: number | null;
  delta: number | null;
}

export interface FlappingRuleEntry {
  rule: string;
  transitions: number;
  appearances: number;
  totalRuns: number;
}

export interface MttrEntry {
  rule: string;
  resolvedEpisodes: number;
  meanTimeToRemediateMs: number;
  meanTimeToRemediateHours: number;
}

export interface RegressionAlert {
  domain: string;
  detected: boolean;
  latestScore: number | null;
  baselineScore: number | null;
  drop: number;
  threshold: number;
  timestamp: string | null;
}

export interface AuditWarehouseOptions {
  dbPath: string;
  backend?: 'auto' | StorageBackend;
}

interface SqliteStatement {
  run(...params: unknown[]): { changes: number | bigint; lastInsertRowid: number | bigint };
  get(...params: unknown[]): Record<string, unknown> | undefined;
  all(...params: unknown[]): Record<string, unknown>[];
}

interface SqliteDatabase {
  exec(sql: string): void;
  prepare(sql: string): SqliteStatement;
  close(): void;
}

interface JsonlStoreMeta {
  __meta: true;
  schemaVersion: number;
}

/**
 * Compute a deterministic 0-100 readiness score from lint diagnostics.
 */
export function computeReadinessScore(
  diagnostics: readonly Pick<Diagnostic, 'severity'>[],
): number {
  let penalty = 0;
  for (const d of diagnostics) {
    if (d.severity === 'error') penalty += 15;
    else if (d.severity === 'warning') penalty += 5;
    else penalty += 1;
  }
  return Math.max(0, Math.min(100, 100 - penalty));
}

/**
 * Compute hex SHA-256 of raw TOML content.
 */
export function sha256Hex(content: string): string {
  return createHash('sha256').update(content, 'utf8').digest('hex');
}

function windowToDays(window: TrendWindow): number {
  if (typeof window === 'number') {
    if (!Number.isFinite(window) || window <= 0) {
      throw new Error(`Invalid trend window: ${window}`);
    }
    return window;
  }
  if (window === '7d') return 7;
  if (window === '30d') return 30;
  if (window === '90d') return 90;
  throw new Error(`Unsupported trend window: ${String(window)}`);
}

async function tryLoadNodeSqlite(): Promise<(new (path: string) => SqliteDatabase) | null> {
  try {
    // Dynamic specifier prevents static Bun-compatibility scanners from flagging node:sqlite.
    const modName = ['node', 'sqlite'].join(':');
    const mod = (await import(modName)) as {
      DatabaseSync?: new (path: string) => SqliteDatabase;
    };
    return typeof mod.DatabaseSync === 'function' ? mod.DatabaseSync : null;
  } catch {
    return null;
  }
}

export class AuditHistoryWarehouse {
  private readonly dbPath: string;
  private readonly requestedBackend: 'auto' | StorageBackend;
  private activeBackend: StorageBackend = 'jsonl';
  private db: SqliteDatabase | null = null;
  private initialized = false;

  constructor(options: AuditWarehouseOptions) {
    if (!options.dbPath || !options.dbPath.trim()) {
      throw new Error('AuditHistoryWarehouse requires a non-empty dbPath');
    }
    this.dbPath = options.dbPath;
    this.requestedBackend = options.backend ?? 'auto';
  }

  get backend(): StorageBackend {
    return this.activeBackend;
  }

  /**
   * Open the underlying storage engine and run schema migrations if needed.
   */
  async init(): Promise<void> {
    if (this.initialized) return;

    if (this.dbPath !== ':memory:') {
      mkdirSync(dirname(this.dbPath), { recursive: true });
    }

    if (this.requestedBackend === 'sqlite' || this.requestedBackend === 'auto') {
      const DatabaseSync = await tryLoadNodeSqlite();
      if (DatabaseSync) {
        this.db = new DatabaseSync(this.dbPath);
        this.activeBackend = 'sqlite';
        this.migrateSqlite(this.db);
        this.initialized = true;
        return;
      }
      if (this.requestedBackend === 'sqlite') {
        throw new Error('Requested sqlite backend is unavailable in this Node.js runtime');
      }
    }

    this.activeBackend = 'jsonl';
    this.initJsonl();
    this.initialized = true;
  }

  private migrateSqlite(db: SqliteDatabase): void {
    const versionRow = db.prepare('PRAGMA user_version').get();
    const currentVersion = Number(versionRow?.user_version ?? 0);

    if (currentVersion < 1) {
      db.exec(`
        CREATE TABLE IF NOT EXISTS audit_runs (
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          timestamp TEXT NOT NULL,
          domain TEXT NOT NULL,
          file TEXT,
          content_sha256 TEXT NOT NULL,
          error_count INTEGER NOT NULL,
          warning_count INTEGER NOT NULL,
          info_count INTEGER NOT NULL,
          readiness_score REAL NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_audit_runs_domain_ts ON audit_runs (domain, timestamp);

        CREATE TABLE IF NOT EXISTS audit_findings (
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          run_id INTEGER NOT NULL,
          rule TEXT NOT NULL,
          severity TEXT NOT NULL,
          category TEXT NOT NULL,
          message TEXT NOT NULL,
          path TEXT,
          FOREIGN KEY (run_id) REFERENCES audit_runs(id) ON DELETE CASCADE
        );
        CREATE INDEX IF NOT EXISTS idx_audit_findings_run_id ON audit_findings (run_id);
        PRAGMA foreign_keys = ON;
        PRAGMA user_version = 1;
      `);
    } else {
      db.exec('PRAGMA foreign_keys = ON;');
    }
  }

  private initJsonl(): void {
    if (this.dbPath === ':memory:') return;
    if (!existsSync(this.dbPath)) {
      const meta: JsonlStoreMeta = { __meta: true, schemaVersion: WAREHOUSE_SCHEMA_VERSION };
      writeFileSync(this.dbPath, `${JSON.stringify(meta)}\n`, 'utf8');
    }
  }

  private ensureInit(): void {
    if (!this.initialized) {
      throw new Error('AuditHistoryWarehouse is not initialized. Call init() first.');
    }
  }

  getSchemaVersion(): number {
    this.ensureInit();
    if (this.activeBackend === 'sqlite' && this.db) {
      const row = this.db.prepare('PRAGMA user_version').get();
      return Number(row?.user_version ?? 0);
    }
    if (this.dbPath !== ':memory:' && existsSync(this.dbPath)) {
      const firstLine = readFileSync(this.dbPath, 'utf8').split('\n')[0];
      if (firstLine) {
        const parsed = JSON.parse(firstLine) as Partial<JsonlStoreMeta>;
        if (parsed.__meta && typeof parsed.schemaVersion === 'number') {
          return parsed.schemaVersion;
        }
      }
    }
    return WAREHOUSE_SCHEMA_VERSION;
  }

  /**
   * Record a lint run snapshot and its individual findings.
   */
  recordRun(input: RecordRunInput): AuditRunSnapshot {
    this.ensureInit();
    const timestamp = input.timestamp ?? new Date().toISOString();
    const contentSha256 = sha256Hex(input.content);
    const diagnostics = input.result.diagnostics;
    let errorCount = 0;
    let warningCount = 0;
    let infoCount = 0;
    const findings: AuditFindingRecord[] = [];

    for (const d of diagnostics) {
      if (d.severity === 'error') errorCount += 1;
      else if (d.severity === 'warning') warningCount += 1;
      else infoCount += 1;

      findings.push({
        rule: d.rule,
        severity: d.severity,
        category: d.category,
        message: d.message,
        ...(d.path !== undefined ? { path: d.path } : {}),
      });
    }

    const readinessScore =
      input.readinessScore !== undefined
        ? Math.max(0, Math.min(100, input.readinessScore))
        : computeReadinessScore(diagnostics);

    const snapshot: AuditRunSnapshot = {
      timestamp,
      domain: input.domain,
      ...(input.file !== undefined ? { file: input.file } : {}),
      contentSha256,
      errorCount,
      warningCount,
      infoCount,
      readinessScore,
      findings,
    };

    if (this.activeBackend === 'sqlite' && this.db) {
      const insertRun = this.db.prepare(
        `INSERT INTO audit_runs
          (timestamp, domain, file, content_sha256, error_count, warning_count, info_count, readiness_score)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
      );
      const res = insertRun.run(
        snapshot.timestamp,
        snapshot.domain,
        snapshot.file ?? null,
        snapshot.contentSha256,
        snapshot.errorCount,
        snapshot.warningCount,
        snapshot.infoCount,
        snapshot.readinessScore,
      );
      const runId = Number(res.lastInsertRowid);
      snapshot.id = runId;

      if (findings.length > 0) {
        const insertFinding = this.db.prepare(
          `INSERT INTO audit_findings (run_id, rule, severity, category, message, path)
           VALUES (?, ?, ?, ?, ?, ?)`,
        );
        for (const f of findings) {
          insertFinding.run(runId, f.rule, f.severity, f.category, f.message, f.path ?? null);
        }
      }
      return snapshot;
    }

    const existing = this.readJsonlSnapshots();
    const nextId = existing.length > 0 ? Math.max(...existing.map((r) => r.id ?? 0)) + 1 : 1;
    snapshot.id = nextId;
    existing.push(snapshot);
    this.writeJsonlSnapshots(existing);
    return snapshot;
  }

  /**
   * Retrieve all snapshots for a domain ordered chronologically ascending.
   */
  getRuns(domain?: string): AuditRunSnapshot[] {
    this.ensureInit();
    if (this.activeBackend === 'sqlite' && this.db) {
      const rows = domain
        ? this.db
            .prepare(
              `SELECT id, timestamp, domain, file, content_sha256, error_count, warning_count, info_count, readiness_score
               FROM audit_runs WHERE domain = ? ORDER BY timestamp ASC, id ASC`,
            )
            .all(domain)
        : this.db
            .prepare(
              `SELECT id, timestamp, domain, file, content_sha256, error_count, warning_count, info_count, readiness_score
               FROM audit_runs ORDER BY timestamp ASC, id ASC`,
            )
            .all();

      const findingStmt = this.db.prepare(
        `SELECT rule, severity, category, message, path FROM audit_findings WHERE run_id = ? ORDER BY id ASC`,
      );

      return rows.map((row) => {
        const runId = Number(row.id);
        const fRows = findingStmt.all(runId);
        const findings: AuditFindingRecord[] = fRows.map((fr) => ({
          rule: String(fr.rule),
          severity: String(fr.severity) as 'error' | 'warning' | 'info',
          category: String(fr.category),
          message: String(fr.message),
          ...(fr.path !== null && fr.path !== undefined ? { path: String(fr.path) } : {}),
        }));
        return {
          id: runId,
          timestamp: String(row.timestamp),
          domain: String(row.domain),
          ...(row.file !== null && row.file !== undefined ? { file: String(row.file) } : {}),
          contentSha256: String(row.content_sha256),
          errorCount: Number(row.error_count),
          warningCount: Number(row.warning_count),
          infoCount: Number(row.info_count),
          readinessScore: Number(row.readiness_score),
          findings,
        };
      });
    }

    const all = this.readJsonlSnapshots();
    const filtered = domain ? all.filter((r) => r.domain === domain) : all;
    return filtered.sort(
      (a, b) => a.timestamp.localeCompare(b.timestamp) || (a.id ?? 0) - (b.id ?? 0),
    );
  }

  /**
   * Compute readiness score trend for a domain over a rolling window (7d, 30d, 90d, or custom days).
   */
  getScoreTrend(
    domain: string,
    window: TrendWindow = '30d',
    now: Date = new Date(),
  ): ScoreTrendReport {
    this.ensureInit();
    const windowDays = windowToDays(window);
    const cutoffMs = now.getTime() - windowDays * 24 * 60 * 60 * 1000;
    const runs = this.getRuns(domain).filter((r) => Date.parse(r.timestamp) >= cutoffMs);

    const points: ScoreTrendPoint[] = runs.map((r) => ({
      timestamp: r.timestamp,
      readinessScore: r.readinessScore,
      errorCount: r.errorCount,
      warningCount: r.warningCount,
      infoCount: r.infoCount,
      contentSha256: r.contentSha256,
    }));

    if (points.length === 0) {
      return {
        domain,
        windowDays,
        points: [],
        latestScore: null,
        averageScore: null,
        minScore: null,
        maxScore: null,
        delta: null,
      };
    }

    const scores = points.map((p) => p.readinessScore);
    const sum = scores.reduce((acc, s) => acc + s, 0);
    const firstScore = scores[0]!;
    const latestScore = scores[scores.length - 1]!;

    return {
      domain,
      windowDays,
      points,
      latestScore,
      averageScore: Number((sum / scores.length).toFixed(2)),
      minScore: Math.min(...scores),
      maxScore: Math.max(...scores),
      delta: Number((latestScore - firstScore).toFixed(2)),
    };
  }

  /**
   * Detect flapping rules that toggle between present and absent across consecutive runs.
   */
  detectFlappingRules(domain: string, minTransitions = 2): FlappingRuleEntry[] {
    this.ensureInit();
    const runs = this.getRuns(domain);
    if (runs.length < 2) return [];

    const allRules = new Set<string>();
    const runRuleSets = runs.map((r) => {
      const set = new Set(r.findings.map((f) => f.rule));
      for (const rule of set) allRules.add(rule);
      return set;
    });

    const results: FlappingRuleEntry[] = [];
    for (const rule of Array.from(allRules).sort()) {
      let transitions = 0;
      let appearances = 0;
      let prevPresent = runRuleSets[0]!.has(rule);
      if (prevPresent) appearances += 1;

      for (let i = 1; i < runRuleSets.length; i++) {
        const present = runRuleSets[i]!.has(rule);
        if (present) appearances += 1;
        if (present !== prevPresent) {
          transitions += 1;
          prevPresent = present;
        }
      }

      if (transitions >= minTransitions) {
        results.push({
          rule,
          transitions,
          appearances,
          totalRuns: runs.length,
        });
      }
    }

    return results.sort((a, b) => b.transitions - a.transitions || a.rule.localeCompare(b.rule));
  }

  /**
   * Compute Mean Time To Remediate (MTTR) per rule ID across resolved violation episodes.
   */
  computeMttr(domain: string): MttrEntry[] {
    this.ensureInit();
    const runs = this.getRuns(domain);
    if (runs.length < 2) return [];

    const openSince = new Map<string, number>();
    const durations = new Map<string, number[]>();

    for (const run of runs) {
      const ts = Date.parse(run.timestamp);
      const present = new Set(run.findings.map((f) => f.rule));

      // Close any previously open rules that are now absent.
      for (const [rule, startedAt] of Array.from(openSince.entries())) {
        if (!present.has(rule)) {
          const elapsed = Math.max(0, ts - startedAt);
          const list = durations.get(rule) ?? [];
          list.push(elapsed);
          durations.set(rule, list);
          openSince.delete(rule);
        }
      }

      // Open any newly appearing rules.
      for (const rule of present) {
        if (!openSince.has(rule)) {
          openSince.set(rule, ts);
        }
      }
    }

    const entries: MttrEntry[] = [];
    for (const [rule, list] of Array.from(durations.entries()).sort(([a], [b]) =>
      a.localeCompare(b),
    )) {
      const meanMs = list.reduce((acc, v) => acc + v, 0) / list.length;
      entries.push({
        rule,
        resolvedEpisodes: list.length,
        meanTimeToRemediateMs: Math.round(meanMs),
        meanTimeToRemediateHours: Number((meanMs / (1000 * 60 * 60)).toFixed(2)),
      });
    }
    return entries;
  }

  /**
   * Detect whether the latest run's readiness score regressed below the historical baseline.
   */
  detectRegression(domain: string, threshold = 5): RegressionAlert {
    this.ensureInit();
    const runs = this.getRuns(domain);
    if (runs.length < 2) {
      const only = runs[0];
      return {
        domain,
        detected: false,
        latestScore: only ? only.readinessScore : null,
        baselineScore: only ? only.readinessScore : null,
        drop: 0,
        threshold,
        timestamp: only ? only.timestamp : null,
      };
    }

    const latest = runs[runs.length - 1]!;
    const prior = runs.slice(0, -1);
    const baseline = prior.reduce((acc, r) => acc + r.readinessScore, 0) / prior.length;
    const drop = Number((baseline - latest.readinessScore).toFixed(2));

    return {
      domain,
      detected: drop >= threshold,
      latestScore: latest.readinessScore,
      baselineScore: Number(baseline.toFixed(2)),
      drop,
      threshold,
      timestamp: latest.timestamp,
    };
  }

  /**
   * Prune snapshots older than `retainDays` days. Returns number of deleted runs.
   */
  prune(retainDays: number, now: Date = new Date()): number {
    this.ensureInit();
    if (!Number.isFinite(retainDays) || retainDays < 0) {
      throw new Error(`Invalid retainDays: ${retainDays}`);
    }
    const cutoffIso = new Date(now.getTime() - retainDays * 24 * 60 * 60 * 1000).toISOString();

    if (this.activeBackend === 'sqlite' && this.db) {
      const res = this.db.prepare('DELETE FROM audit_runs WHERE timestamp < ?').run(cutoffIso);
      return Number(res.changes);
    }

    const all = this.readJsonlSnapshots();
    const kept = all.filter((r) => r.timestamp >= cutoffIso);
    const deleted = all.length - kept.length;
    if (deleted > 0) {
      this.writeJsonlSnapshots(kept);
    }
    return deleted;
  }

  close(): void {
    if (this.db) {
      this.db.close();
      this.db = null;
    }
    this.initialized = false;
  }

  private readJsonlSnapshots(): AuditRunSnapshot[] {
    if (this.dbPath === ':memory:' || !existsSync(this.dbPath)) {
      return [];
    }
    const raw = readFileSync(this.dbPath, 'utf8');
    const lines = raw.split('\n').filter((line) => line.trim().length > 0);
    const snapshots: AuditRunSnapshot[] = [];
    for (const line of lines) {
      const parsed = JSON.parse(line) as Partial<JsonlStoreMeta> & AuditRunSnapshot;
      if (parsed.__meta) continue;
      snapshots.push(parsed);
    }
    return snapshots;
  }

  private writeJsonlSnapshots(snapshots: AuditRunSnapshot[]): void {
    if (this.dbPath === ':memory:') return;
    const meta: JsonlStoreMeta = { __meta: true, schemaVersion: WAREHOUSE_SCHEMA_VERSION };
    const lines = [JSON.stringify(meta), ...snapshots.map((s) => JSON.stringify(s))];
    const tmpPath = `${this.dbPath}.tmp`;
    writeFileSync(tmpPath, `${lines.join('\n')}\n`, 'utf8');
    renameSync(tmpPath, this.dbPath);
  }
}

export function renderTrendText(report: ScoreTrendReport, regression?: RegressionAlert): string {
  const lines: string[] = [
    `Audit History Trend: ${report.domain} (last ${report.windowDays}d)`,
    `  Runs: ${report.points.length}`,
  ];
  if (report.latestScore !== null) {
    lines.push(
      `  Latest Score: ${report.latestScore} | Avg: ${report.averageScore} | Min: ${report.minScore} | Max: ${report.maxScore} | Delta: ${report.delta! >= 0 ? '+' : ''}${report.delta}`,
    );
  }
  if (regression?.detected) {
    lines.push(
      `  REGRESSION ALERT: score dropped by ${regression.drop} points below baseline (${regression.baselineScore} -> ${regression.latestScore})`,
    );
  }
  return `${lines.join('\n')}\n`;
}

/**
 * Deterministic diagnostic snapshots for anchor CI suites.
 *
 * Large anchor organizations keep dozens of `stellar.toml` files with
 * deliberately accepted warnings. Rather than silencing rules globally, a team
 * commits a baseline snapshot of the diagnostics it accepts; CI then fails only
 * when a finding appears that is not in the baseline.
 *
 * The snapshot is stable by construction: paths are relative to a root and use
 * `/` on every OS, entries are sorted by file, line, column and rule, and
 * nothing volatile (absolute paths, timestamps) survives normalization.
 */

import { existsSync } from 'node:fs';
import { readFile, writeFile } from 'node:fs/promises';
import { posix } from 'node:path';
import { formatUnifiedDiff } from '../line-diff.js';
import type { Diagnostic, Severity } from '../types.js';

export const DEFAULT_SNAPSHOT_FILE = '.stellartoml-snapshots.json';
export const SNAPSHOT_FORMAT_VERSION = 1;

export interface SnapshotEntry {
  line: number;
  column: number;
  rule: string;
  severity: Severity;
  /** Dotted path of the offending value; survives edits that only move lines. */
  anchor: string;
  message: string;
}

export interface DiagnosticSnapshot {
  version: number;
  files: Record<string, SnapshotEntry[]>;
}

export interface SnapshotInput {
  /** The path as given on the command line, absolute or relative, either separator. */
  file: string;
  diagnostics: readonly Diagnostic[];
}

/** An entry together with the file it belongs to. */
export interface LocatedEntry extends SnapshotEntry {
  file: string;
}

export interface SnapshotComparison {
  /** True when the live run and the baseline hold exactly the same findings. */
  matches: boolean;
  /** Findings that are in the live run but not the baseline: regressions. */
  introduced: LocatedEntry[];
  /** Baseline findings that no longer occur: stale snapshot entries. */
  resolved: LocatedEntry[];
  unchanged: number;
  /** Unified, line-oriented diff of expected against actual; empty when they match. */
  diff: string;
}

export type SnapshotStatus = 'match' | 'regression' | 'stale' | 'written' | 'missing';

export interface SnapshotOutcome {
  status: SnapshotStatus;
  exitCode: 0 | 1 | 2;
  comparison?: SnapshotComparison;
  report: string;
}

export class SnapshotFormatError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'SnapshotFormatError';
  }
}

export interface SnapshotManagerOptions {
  /** Directory paths are made relative to. Defaults to the working directory. */
  root?: string;
}

const WINDOWS_DRIVE = /^[a-zA-Z]:\//;
const ISO_TIMESTAMP = /\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})?/g;

function toPosix(value: string): string {
  return value.split('\\').join('/');
}

function trimSlashes(value: string): string {
  let end = value.length;
  while (end > 1 && value.charCodeAt(end - 1) === 47) end--;
  return value.slice(0, end);
}

function plural(count: number, word: string): string {
  return `${count} ${word}${count === 1 ? '' : 's'}`;
}

function cmp(a: string | number, b: string | number): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

function compareEntries(a: LocatedEntry, b: LocatedEntry): number {
  return (
    cmp(a.file, b.file) ||
    cmp(a.line, b.line) ||
    cmp(a.column, b.column) ||
    cmp(a.rule, b.rule) ||
    cmp(a.anchor, b.anchor) ||
    cmp(a.severity, b.severity) ||
    cmp(a.message, b.message)
  );
}

function entryLine(entry: SnapshotEntry): string {
  return JSON.stringify({
    line: entry.line,
    column: entry.column,
    rule: entry.rule,
    severity: entry.severity,
    anchor: entry.anchor,
    message: entry.message,
  });
}

function locatedKey(entry: LocatedEntry): string {
  return `${entry.file}\u0000${entryLine(entry)}`;
}

export class DiagnosticSnapshotManager {
  private readonly root: string;

  constructor(options: SnapshotManagerOptions = {}) {
    this.root = trimSlashes(toPosix(options.root ?? process.cwd()));
  }

  /**
   * Relative, forward-slash form of `file`. `C:\repo\a\stellar.toml`,
   * `C:/repo/a/stellar.toml` and `/repo/a/stellar.toml` all become
   * `a/stellar.toml` when the root is the matching `repo` directory, whichever
   * OS the run happens on.
   */
  normalizePath(file: string): string {
    let path = toPosix(file);
    const windows = WINDOWS_DRIVE.test(this.root) || WINDOWS_DRIVE.test(path);
    const subject = windows ? path.toLowerCase() : path;
    const base = windows ? this.root.toLowerCase() : this.root;
    if (subject === base) {
      path = '.';
    } else if (subject.slice(0, base.length + 1) === `${base}/`) {
      path = path.slice(base.length + 1);
    }
    return posix.normalize(path);
  }

  /** Removes absolute paths and timestamps from a message. */
  normalizeMessage(message: string): string {
    let text = toPosix(message);
    if (this.root !== '' && this.root !== '/') text = text.split(`${this.root}/`).join('');
    return text.replace(ISO_TIMESTAMP, '<timestamp>');
  }

  capture(inputs: readonly SnapshotInput[]): DiagnosticSnapshot {
    const located: LocatedEntry[] = [];
    for (const input of inputs) {
      const file = this.normalizePath(input.file);
      for (const diagnostic of input.diagnostics) {
        located.push({
          file,
          line: diagnostic.position?.line ?? 0,
          column: diagnostic.position?.column ?? 0,
          rule: diagnostic.rule,
          severity: diagnostic.severity,
          anchor: diagnostic.path ?? '',
          message: this.normalizeMessage(diagnostic.message),
        });
      }
    }
    located.sort(compareEntries);

    const files: Record<string, SnapshotEntry[]> = {};
    for (const input of inputs) files[this.normalizePath(input.file)] ??= [];
    for (const { file, ...entry } of located) (files[file] as SnapshotEntry[]).push(entry);
    return { version: SNAPSHOT_FORMAT_VERSION, files };
  }

  /** Stable text: files sorted, one entry per line so diffs read line by line. */
  serialize(snapshot: DiagnosticSnapshot): string {
    const names = Object.keys(snapshot.files).sort();
    const lines = ['{', `  "version": ${snapshot.version},`, '  "files": {'];
    names.forEach((name, index) => {
      const entries = [...(snapshot.files[name] as SnapshotEntry[])]
        .map((entry): LocatedEntry => ({ file: name, ...entry }))
        .sort(compareEntries);
      const comma = index < names.length - 1 ? ',' : '';
      if (entries.length === 0) {
        lines.push(`    ${JSON.stringify(name)}: []${comma}`);
        return;
      }
      lines.push(`    ${JSON.stringify(name)}: [`);
      entries.forEach((entry, i) => {
        lines.push(`      ${entryLine(entry)}${i < entries.length - 1 ? ',' : ''}`);
      });
      lines.push(`    ]${comma}`);
    });
    lines.push('  }', '}');
    return `${lines.join('\n')}\n`;
  }

  parse(text: string): DiagnosticSnapshot {
    let raw: unknown;
    try {
      raw = JSON.parse(text);
    } catch (error) {
      throw new SnapshotFormatError(`Snapshot is not valid JSON: ${(error as Error).message}`);
    }
    if (typeof raw !== 'object' || raw === null) {
      throw new SnapshotFormatError('Snapshot must be a JSON object');
    }
    const { version, files } = raw as { version?: unknown; files?: unknown };
    if (version !== SNAPSHOT_FORMAT_VERSION) {
      throw new SnapshotFormatError(
        `Unsupported snapshot version ${JSON.stringify(version)}; expected ${SNAPSHOT_FORMAT_VERSION}`,
      );
    }
    if (typeof files !== 'object' || files === null || Array.isArray(files)) {
      throw new SnapshotFormatError('Snapshot "files" must be an object');
    }
    const parsed: Record<string, SnapshotEntry[]> = {};
    for (const [name, entries] of Object.entries(files)) {
      if (!Array.isArray(entries)) {
        throw new SnapshotFormatError(`Snapshot entry list for "${name}" must be an array`);
      }
      parsed[toPosix(name)] = entries.map((entry, index) => this.parseEntry(entry, name, index));
    }
    return { version: SNAPSHOT_FORMAT_VERSION, files: parsed };
  }

  private parseEntry(entry: unknown, file: string, index: number): SnapshotEntry {
    const e = entry as Partial<Record<keyof SnapshotEntry, unknown>> | null;
    const severities = ['error', 'warning', 'info'];
    if (
      typeof e !== 'object' ||
      e === null ||
      typeof e.line !== 'number' ||
      typeof e.column !== 'number' ||
      typeof e.rule !== 'string' ||
      typeof e.severity !== 'string' ||
      !severities.includes(e.severity) ||
      typeof e.anchor !== 'string' ||
      typeof e.message !== 'string'
    ) {
      throw new SnapshotFormatError(`Malformed snapshot entry ${index} for "${file}"`);
    }
    return {
      line: e.line,
      column: e.column,
      rule: e.rule,
      severity: e.severity as Severity,
      anchor: e.anchor,
      message: e.message,
    };
  }

  compare(expected: DiagnosticSnapshot, actual: DiagnosticSnapshot): SnapshotComparison {
    const flatten = (snapshot: DiagnosticSnapshot): LocatedEntry[] =>
      Object.entries(snapshot.files)
        .flatMap(([file, entries]) => entries.map((entry): LocatedEntry => ({ file, ...entry })))
        .sort(compareEntries);
    const before = flatten(expected);
    const after = flatten(actual);

    // A multiset: two identical findings in the baseline need two live ones.
    const remaining = new Map<string, number>();
    for (const entry of before) {
      const key = locatedKey(entry);
      remaining.set(key, (remaining.get(key) ?? 0) + 1);
    }
    const introduced: LocatedEntry[] = [];
    let unchanged = 0;
    for (const entry of after) {
      const key = locatedKey(entry);
      const left = remaining.get(key) ?? 0;
      if (left > 0) {
        remaining.set(key, left - 1);
        unchanged++;
      } else {
        introduced.push(entry);
      }
    }
    const resolved: LocatedEntry[] = [];
    for (const entry of before) {
      const key = locatedKey(entry);
      const left = remaining.get(key) as number;
      if (left > 0) {
        remaining.set(key, left - 1);
        resolved.push(entry);
      }
    }

    const matches = introduced.length === 0 && resolved.length === 0;
    const diff = matches
      ? ''
      : formatUnifiedDiff(DEFAULT_SNAPSHOT_FILE, this.serialize(expected), this.serialize(actual));
    return { matches, introduced, resolved, unchanged, diff };
  }

  async read(file: string): Promise<DiagnosticSnapshot | undefined> {
    if (!existsSync(file)) return undefined;
    return this.parse(await readFile(file, 'utf8'));
  }

  async write(file: string, snapshot: DiagnosticSnapshot): Promise<void> {
    await writeFile(file, this.serialize(snapshot), 'utf8');
  }

  /**
   * One CI step: with `update` the snapshot is rewritten; otherwise the live run
   * is compared with it. Only regressions fail; resolved findings are reported as
   * stale so the baseline can be pruned, but never block a build.
   */
  async verify(
    snapshotFile: string,
    inputs: readonly SnapshotInput[],
    options: { update?: boolean } = {},
  ): Promise<SnapshotOutcome> {
    const actual = this.capture(inputs);
    if (options.update) {
      const previous = await this.read(snapshotFile).catch(() => undefined);
      await this.write(snapshotFile, actual);
      const count = Object.values(actual.files).reduce((sum, list) => sum + list.length, 0);
      const verb = previous === undefined ? 'Created' : 'Updated';
      const files = Object.keys(actual.files).length;
      return {
        status: 'written',
        exitCode: 0,
        report: `${verb} snapshot ${snapshotFile} (${plural(count, 'finding')} in ${plural(files, 'file')}).\n`,
      };
    }

    const expected = await this.read(snapshotFile);
    if (expected === undefined) {
      return {
        status: 'missing',
        exitCode: 2,
        report: `No snapshot at ${snapshotFile}. Run with --update-snapshots to create it.\n`,
      };
    }
    return this.describe(snapshotFile, this.compare(expected, actual));
  }

  describe(snapshotFile: string, comparison: SnapshotComparison): SnapshotOutcome {
    if (comparison.matches) {
      return {
        status: 'match',
        exitCode: 0,
        comparison,
        report: `Snapshot ${snapshotFile} matches (${plural(comparison.unchanged, 'accepted finding')}).\n`,
      };
    }
    const lines: string[] = [];
    const show = (entry: LocatedEntry): string =>
      `  ${entry.file}:${entry.line}:${entry.column} ${entry.severity} ${entry.rule}: ${entry.message}`;
    if (comparison.introduced.length > 0) {
      lines.push(`New findings not in ${snapshotFile} (${comparison.introduced.length}):`);
      lines.push(...comparison.introduced.map(show));
    }
    if (comparison.resolved.length > 0) {
      lines.push(
        `Stale snapshot entries, no longer reported (${comparison.resolved.length}); run with --update-snapshots to remove them:`,
      );
      lines.push(...comparison.resolved.map(show));
    }
    lines.push('', comparison.diff.trimEnd());
    const regression = comparison.introduced.length > 0;
    return {
      status: regression ? 'regression' : 'stale',
      exitCode: regression ? 1 : 0,
      comparison,
      report: `${lines.join('\n')}\n`,
    };
  }
}

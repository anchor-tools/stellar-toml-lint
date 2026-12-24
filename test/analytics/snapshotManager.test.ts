import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  DEFAULT_SNAPSHOT_FILE,
  DiagnosticSnapshotManager,
  SnapshotFormatError,
} from '../../src/analytics/snapshotManager.js';
import type { Diagnostic } from '../../src/types.js';

const diag = (over: Partial<Diagnostic> = {}): Diagnostic => ({
  rule: 'general/version',
  severity: 'warning',
  category: 'general',
  message: 'VERSION is missing',
  path: 'VERSION',
  position: { line: 1, column: 1 },
  ...over,
});

const posix = new DiagnosticSnapshotManager({ root: '/repo' });
const windows = new DiagnosticSnapshotManager({ root: 'C:\\repo' });

describe('path normalization', () => {
  it('makes POSIX and Windows paths identical', () => {
    expect(posix.normalizePath('/repo/anchors/stellar.toml')).toBe('anchors/stellar.toml');
    expect(posix.normalizePath('anchors\\stellar.toml')).toBe('anchors/stellar.toml');
    expect(windows.normalizePath('C:\\repo\\anchors\\stellar.toml')).toBe('anchors/stellar.toml');
    expect(windows.normalizePath('c:/REPO/anchors/stellar.toml')).toBe('anchors/stellar.toml');
    expect(windows.normalizePath('.\\anchors\\..\\stellar.toml')).toBe('stellar.toml');
  });

  it('handles the root itself, dot prefixes, and paths outside the root', () => {
    expect(posix.normalizePath('/repo')).toBe('.');
    expect(posix.normalizePath('/repo/')).toBe('.');
    expect(posix.normalizePath('./stellar.toml')).toBe('stellar.toml');
    expect(posix.normalizePath('/elsewhere/stellar.toml')).toBe('/elsewhere/stellar.toml');
    expect(posix.normalizePath('/repository/stellar.toml')).toBe('/repository/stellar.toml');
    expect(new DiagnosticSnapshotManager({ root: '/' }).normalizePath('/a/b.toml')).toBe(
      '/a/b.toml',
    );
  });

  it('ignores trailing slashes on the root', () => {
    expect(new DiagnosticSnapshotManager({ root: '/repo//' }).normalizePath('/repo/a.toml')).toBe(
      'a.toml',
    );
  });

  it('defaults the root to the working directory', () => {
    const manager = new DiagnosticSnapshotManager();
    expect(manager.normalizePath(join(process.cwd(), 'a', 'stellar.toml'))).toBe('a/stellar.toml');
  });

  it('strips the root and timestamps from messages', () => {
    expect(posix.normalizeMessage('read /repo/a/stellar.toml at 2026-01-02T03:04:05.678Z')).toBe(
      'read a/stellar.toml at <timestamp>',
    );
    expect(windows.normalizeMessage('C:\\repo\\a.toml 2026-01-02T03:04:05+01:00')).toBe(
      'a.toml <timestamp>',
    );
    expect(new DiagnosticSnapshotManager({ root: '/' }).normalizeMessage('x /a')).toBe('x /a');
  });
});

describe('capture and serialize', () => {
  it('sorts by file, line, column and rule and is order independent', () => {
    const a = diag({ rule: 'b/rule', position: { line: 3, column: 1 } });
    const b = diag({ rule: 'a/rule', position: { line: 3, column: 1 } });
    const c = diag({ rule: 'z/rule', position: { line: 1, column: 9 } });
    const d = diag({ rule: 'z/rule', position: { line: 1, column: 2 } });
    const forward = posix.serialize(
      posix.capture([
        { file: '/repo/b.toml', diagnostics: [a, b] },
        { file: '/repo/a.toml', diagnostics: [c, d] },
      ]),
    );
    const backward = posix.serialize(
      posix.capture([
        { file: 'a.toml', diagnostics: [d, c] },
        { file: 'b.toml', diagnostics: [b, a] },
      ]),
    );
    expect(forward).toBe(backward);
    const parsed = JSON.parse(forward);
    expect(Object.keys(parsed.files)).toEqual(['a.toml', 'b.toml']);
    expect(parsed.files['a.toml'].map((e: any) => [e.line, e.column])).toEqual([
      [1, 2],
      [1, 9],
    ]);
    expect(parsed.files['b.toml'].map((e: any) => e.rule)).toEqual(['a/rule', 'b/rule']);
    expect(forward.endsWith('\n')).toBe(true);
  });

  it('breaks ties on anchor, severity and message', () => {
    const entries = [
      diag({ path: 'B', message: 'x' }),
      diag({ path: 'A', message: 'x' }),
      diag({ path: 'A', message: 'x', severity: 'error' }),
      diag({ path: 'A', message: 'a' }),
      diag({ path: 'A', message: 'z' }),
    ];
    const snapshot = posix.capture([{ file: 'f.toml', diagnostics: entries }]);
    expect(snapshot.files['f.toml']?.map((e) => `${e.anchor}/${e.severity}/${e.message}`)).toEqual([
      'A/error/x',
      'A/warning/a',
      'A/warning/x',
      'A/warning/z',
      'B/warning/x',
    ]);
  });

  it('is byte-identical for the same findings reported from Windows and POSIX paths', () => {
    const WINROOT = 'C:\\repo\\';
    const POSIXROOT = '/repo/';
    const findings = (root: string) => [
      diag(),
      diag({ rule: 'x/y', position: { line: 4, column: 2 }, message: `at ${root}a.toml` }),
    ];
    const fromWindows = windows.serialize(
      windows.capture([
        { file: 'C:\\repo\\anchors\\stellar.toml', diagnostics: findings(WINROOT) },
      ]),
    );
    const fromPosix = posix.serialize(
      posix.capture([{ file: '/repo/anchors/stellar.toml', diagnostics: findings(POSIXROOT) }]),
    );
    expect(fromWindows).toBe(fromPosix);
    expect(fromPosix).not.toContain('C:');
    expect(fromPosix).not.toContain('\\\\');
  });

  it('uses zero positions and an empty anchor when a finding has none, and keeps clean files', () => {
    const snapshot = posix.capture([
      { file: 'clean.toml', diagnostics: [] },
      { file: 'x.toml', diagnostics: [diag({ position: undefined, path: undefined })] },
    ]);
    expect(snapshot.files['clean.toml']).toEqual([]);
    expect(snapshot.files['x.toml']?.[0]).toMatchObject({ line: 0, column: 0, anchor: '' });
    const text = posix.serialize(snapshot);
    expect(text).toContain('"clean.toml": []');
    expect(posix.parse(text)).toEqual(snapshot);
  });

  it('round-trips through parse', () => {
    const snapshot = posix.capture([
      { file: 'a.toml', diagnostics: [diag(), diag({ rule: 'q/r' })] },
    ]);
    expect(posix.parse(posix.serialize(snapshot))).toEqual(snapshot);
  });
});

describe('parse validation', () => {
  const good = (files: unknown) => JSON.stringify({ version: 1, files });
  const entry = { line: 1, column: 1, rule: 'r', severity: 'error', anchor: '', message: 'm' };

  it('rejects malformed snapshots', () => {
    expect(() => posix.parse('{nope')).toThrow(SnapshotFormatError);
    expect(() => posix.parse('null')).toThrow('must be a JSON object');
    expect(() => posix.parse('3')).toThrow('must be a JSON object');
    expect(() => posix.parse(JSON.stringify({ version: 9, files: {} }))).toThrow('Unsupported');
    expect(() => posix.parse(JSON.stringify({ version: 1 }))).toThrow('"files" must be an object');
    expect(() => posix.parse(good(null))).toThrow('"files" must be an object');
    expect(() => posix.parse(good([]))).toThrow('"files" must be an object');
    expect(() => posix.parse(good({ 'a.toml': 'x' }))).toThrow('must be an array');
    expect(() => posix.parse(good({ 'a.toml': [null] }))).toThrow('Malformed snapshot entry 0');
    expect(() => posix.parse(good({ 'a.toml': [{ ...entry, severity: 'fatal' }] }))).toThrow(
      'Malformed',
    );
    for (const key of ['line', 'column', 'rule', 'severity', 'anchor', 'message']) {
      expect(() => posix.parse(good({ 'a.toml': [{ ...entry, [key]: undefined }] }))).toThrow(
        'Malformed',
      );
    }
  });

  it('normalizes separators in file keys', () => {
    expect(Object.keys(posix.parse(good({ 'a\\b.toml': [entry] })).files)).toEqual(['a/b.toml']);
  });
});

describe('compare', () => {
  const baseline = posix.capture([
    {
      file: 'a.toml',
      diagnostics: [diag(), diag({ rule: 'old/warning', position: { line: 5, column: 1 } })],
    },
  ]);

  it('matches cleanly when findings equal the baseline', () => {
    const result = posix.compare(
      baseline,
      posix.capture([
        {
          file: '/repo/a.toml',
          diagnostics: [diag(), diag({ rule: 'old/warning', position: { line: 5, column: 1 } })],
        },
      ]),
    );
    expect(result.matches).toBe(true);
    expect(result.unchanged).toBe(2);
    expect(result.diff).toBe('');
    expect(posix.describe('s.json', result)).toMatchObject({ status: 'match', exitCode: 0 });
  });

  it('reports newly introduced findings as regressions', () => {
    const live = posix.capture([
      {
        file: 'a.toml',
        diagnostics: [
          diag(),
          diag({ rule: 'old/warning', position: { line: 5, column: 1 } }),
          diag({
            rule: 'new/error',
            severity: 'error',
            position: { line: 9, column: 3 },
            message: 'boom',
          }),
        ],
      },
    ]);
    const result = posix.compare(baseline, live);
    expect(result.matches).toBe(false);
    expect(result.introduced.map((e) => e.rule)).toEqual(['new/error']);
    expect(result.resolved).toEqual([]);
    expect(result.diff).toContain('+      {"line":9,"column":3,"rule":"new/error"');
    const outcome = posix.describe('s.json', result);
    expect(outcome.status).toBe('regression');
    expect(outcome.exitCode).toBe(1);
    expect(outcome.report).toContain('New findings not in s.json (1)');
    expect(outcome.report).toContain('a.toml:9:3 error new/error: boom');
  });

  it('reports resolved findings as stale without failing', () => {
    const live = posix.capture([{ file: 'a.toml', diagnostics: [diag()] }]);
    const result = posix.compare(baseline, live);
    expect(result.introduced).toEqual([]);
    expect(result.resolved.map((e) => e.rule)).toEqual(['old/warning']);
    expect(result.diff).toContain('-      {"line":5,"column":1,"rule":"old/warning"');
    const outcome = posix.describe('s.json', result);
    expect(outcome.status).toBe('stale');
    expect(outcome.exitCode).toBe(0);
    expect(outcome.report).toContain('Stale snapshot entries');
    expect(outcome.report).toContain('--update-snapshots');
  });

  it('reports both when a finding moves', () => {
    const moved = posix.capture([
      {
        file: 'a.toml',
        diagnostics: [diag(), diag({ rule: 'old/warning', position: { line: 6, column: 1 } })],
      },
    ]);
    const result = posix.compare(baseline, moved);
    expect(result.introduced).toHaveLength(1);
    expect(result.resolved).toHaveLength(1);
    expect(posix.describe('s.json', result).exitCode).toBe(1);
  });

  it('counts duplicates as a multiset', () => {
    const one = posix.capture([{ file: 'a.toml', diagnostics: [diag()] }]);
    const two = posix.capture([{ file: 'a.toml', diagnostics: [diag(), diag()] }]);
    expect(posix.compare(one, two).introduced).toHaveLength(1);
    expect(posix.compare(two, one).resolved).toHaveLength(1);
  });

  it('treats a brand-new file as all-new findings and a removed file as stale', () => {
    const added = posix.capture([
      {
        file: 'a.toml',
        diagnostics: [diag(), diag({ rule: 'old/warning', position: { line: 5, column: 1 } })],
      },
      { file: 'b.toml', diagnostics: [diag()] },
    ]);
    expect(posix.compare(baseline, added).introduced.map((e) => e.file)).toEqual(['b.toml']);
    expect(posix.compare(added, baseline).resolved.map((e) => e.file)).toEqual(['b.toml']);
  });

  it('pluralizes the single-finding summary', () => {
    const one = posix.capture([{ file: 'a.toml', diagnostics: [diag()] }]);
    expect(posix.describe('s.json', posix.compare(one, one)).report).toContain(
      '1 accepted finding)',
    );
  });
});

describe('verify on disk', () => {
  let dir: string;
  let manager: DiagnosticSnapshotManager;
  let file: string;
  beforeEach(async () => {
    dir = await mkdtemp(join(tmpdir(), 'snapshots-'));
    manager = new DiagnosticSnapshotManager({ root: dir });
    file = join(dir, DEFAULT_SNAPSHOT_FILE);
  });
  afterEach(async () => {
    await rm(dir, { recursive: true, force: true });
  });

  const input = (...diagnostics: Diagnostic[]) => [
    { file: join(dir, 'stellar.toml'), diagnostics },
  ];

  it('fails with a usage error when no snapshot exists, then creates one on update', async () => {
    const missing = await manager.verify(file, input(diag()));
    expect(missing).toMatchObject({ status: 'missing', exitCode: 2 });
    expect(missing.report).toContain('--update-snapshots');

    const created = await manager.verify(file, input(diag()), { update: true });
    expect(created).toMatchObject({ status: 'written', exitCode: 0 });
    expect(created.report).toContain('Created snapshot');
    expect(created.report).toContain('1 finding in 1 file');
    const text = await readFile(file, 'utf8');
    expect(text).toContain('"stellar.toml"');
    expect(text).not.toContain(dir);
  });

  it('passes on a match, fails on a regression, and updates the baseline', async () => {
    await manager.verify(file, input(diag()), { update: true });
    expect((await manager.verify(file, input(diag()))).status).toBe('match');

    const regression = await manager.verify(file, input(diag(), diag({ rule: 'new/error' })));
    expect(regression).toMatchObject({ status: 'regression', exitCode: 1 });

    const updated = await manager.verify(file, input(diag(), diag({ rule: 'new/error' })), {
      update: true,
    });
    expect(updated.report).toContain('Updated snapshot');
    expect(updated.report).toContain('2 findings in 1 file');
    expect((await manager.verify(file, input(diag(), diag({ rule: 'new/error' })))).status).toBe(
      'match',
    );

    const stale = await manager.verify(file, input(diag()));
    expect(stale).toMatchObject({ status: 'stale', exitCode: 0 });
  });

  it('replaces an unreadable baseline when updating but refuses to compare against it', async () => {
    await writeFile(file, '{broken', 'utf8');
    await expect(manager.verify(file, input(diag()))).rejects.toThrow(SnapshotFormatError);
    const outcome = await manager.verify(file, input(diag()), { update: true });
    expect(outcome.report).toContain('Created snapshot');
    expect((await manager.verify(file, input(diag()))).status).toBe('match');
  });

  it('is deterministic across repeated writes', async () => {
    await manager.verify(file, input(diag(), diag({ rule: 'a/b' })), { update: true });
    const first = await readFile(file, 'utf8');
    await manager.verify(file, input(diag({ rule: 'a/b' }), diag()), { update: true });
    expect(await readFile(file, 'utf8')).toBe(first);
  });

  it('counts findings and files in the update report', async () => {
    const outcome = await manager.verify(
      file,
      [
        { file: join(dir, 'a.toml'), diagnostics: [diag(), diag({ rule: 'x/y' })] },
        { file: join(dir, 'b.toml'), diagnostics: [] },
      ],
      { update: true },
    );
    expect(outcome.report).toContain('2 findings in 2 files');
  });

  it('reads nothing from a path that does not exist', async () => {
    expect(await manager.read(join(dir, 'nope.json'))).toBeUndefined();
  });
});

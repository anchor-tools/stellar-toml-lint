import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import {
  fnEntry,
  metaAndSpecWasm,
  multiTokenEntries,
  sep41Entries,
  sep50Entries,
  specWasm,
} from './specTestHelpers.js';

const run = promisify(execFile);
const here = dirname(fileURLToPath(import.meta.url));
const CLI = join(here, '..', '..', 'dist', 'cli.js');

let dir: string;
let sep41: string;
let sep47Phantom: string;
let sep50: string;
let sep50Missing: string;
let batch: string;
let batchBroken: string;
let abiOld: string;
let abiNew: string;
let abiBreaking: string;
let invalid: string;

async function cli(args: string[]): Promise<{ code: number; stdout: string; stderr: string }> {
  try {
    const { stdout, stderr } = await run('node', [CLI, ...args], {
      env: { ...process.env, NO_COLOR: '1' },
    });
    return { code: 0, stdout, stderr };
  } catch (error) {
    const e = error as { code?: number; stdout?: string; stderr?: string };
    return { code: e.code ?? 1, stdout: e.stdout ?? '', stderr: e.stderr ?? '' };
  }
}

beforeAll(async () => {
  dir = await mkdtemp(join(tmpdir(), 'contract-inspectors-cli-'));
  const write = async (name: string, bytes: Buffer): Promise<string> => {
    const path = join(dir, name);
    await writeFile(path, bytes);
    return path;
  };
  sep41 = await write('sep41.wasm', metaAndSpecWasm([['sep', '41']], sep41Entries()));
  sep47Phantom = await write(
    'phantom.wasm',
    metaAndSpecWasm(
      [['sep', '41']],
      sep41Entries().filter(
        (entry) =>
          entry.switch().name !== 'scSpecEntryFunctionV0' ||
          entry.functionV0().name().toString() !== 'transfer',
      ),
    ),
  );
  sep50 = await write('sep50.wasm', specWasm(sep50Entries()));
  sep50Missing = await write(
    'sep50-missing.wasm',
    specWasm(
      sep50Entries().filter(
        (entry) =>
          entry.switch().name !== 'scSpecEntryFunctionV0' ||
          entry.functionV0().name().toString() !== 'owner_of',
      ),
    ),
  );
  batch = await write('batch.wasm', specWasm(multiTokenEntries()));
  batchBroken = await write('batch-broken.wasm', specWasm([]));
  abiOld = await write('old.wasm', specWasm(sep41Entries()));
  abiNew = await write('new.wasm', specWasm([...sep41Entries(), fnEntry('mint', [], [])]));
  abiBreaking = await write(
    'breaking.wasm',
    specWasm(
      sep41Entries().filter(
        (entry) =>
          entry.switch().name !== 'scSpecEntryFunctionV0' ||
          entry.functionV0().name().toString() !== 'transfer',
      ),
    ),
  );
  invalid = await write('invalid.wasm', Buffer.from([1, 2, 3]));
});

afterAll(async () => {
  await rm(dir, { recursive: true, force: true });
});

// These exercise the built artifact, so they depend on `npm run build`.
describe('verify-sep47 CLI', () => {
  it('verifies a truthful declaration in text and JSON', async () => {
    const text = await cli(['verify-sep47', '--wasm', sep41]);
    expect(text.code).toBe(0);
    expect(text.stdout).toContain('SEP-47 interface declaration check');
    expect(text.stdout).toContain('SEP-41: verified');

    const json = await cli(['verify-sep47', '--wasm', sep41, '--format', 'json']);
    expect(json.code).toBe(0);
    const parsed = JSON.parse(json.stdout) as { ok: boolean; declared: number[] };
    expect(parsed.ok).toBe(true);
    expect(parsed.declared).toEqual([41]);
  });

  it('exits 1 on a phantom declaration', async () => {
    const result = await cli(['verify-sep47', '--wasm', sep47Phantom]);
    expect(result.code).toBe(1);
    expect(result.stdout).toContain('[sep47/phantom-declaration]');
  });

  it.each([
    ['no --wasm', () => ['verify-sep47']],
    ['an unknown format', () => ['verify-sep47', '--wasm', sep41, '--format', 'xml']],
    ['an unknown option', () => ['verify-sep47', '--bogus']],
    ['a missing file', () => ['verify-sep47', '--wasm', join(dir, 'missing.wasm')]],
  ])('exits 2 on %s', async (_name, args) => {
    expect((await cli(args())).code).toBe(2);
  });
});

describe('verify-sep50 CLI', () => {
  it('accepts a compliant contract', async () => {
    const result = await cli(['verify-sep50', '--wasm', sep50]);
    expect(result.code).toBe(0);
    expect(result.stdout).toContain('SEP-50 NFT conformance check');
    expect(result.stdout).toContain('OK');
  });

  it('exits 1 on missing functions and invalid metadata URLs', async () => {
    const missing = await cli(['verify-sep50', '--wasm', sep50Missing, '--format', 'json']);
    expect(missing.code).toBe(1);
    const parsed = JSON.parse(missing.stdout) as { ok: boolean; diagnostics: { rule: string }[] };
    expect(parsed.ok).toBe(false);
    expect(parsed.diagnostics.map((d) => d.rule)).toContain('sep50/missing-function');

    const badUrl = await cli([
      'verify-sep50',
      '--wasm',
      sep50,
      '--metadata-url',
      'http://example.com/token.json',
    ]);
    expect(badUrl.code).toBe(1);
    expect(badUrl.stdout).toContain('[sep50/metadata-url-invalid]');
  });

  it.each([
    ['no --wasm', () => ['verify-sep50']],
    ['an unknown format', () => ['verify-sep50', '--wasm', sep50, '--format', 'xml']],
    ['an unknown option', () => ['verify-sep50', '--bogus']],
    ['a missing file', () => ['verify-sep50', '--wasm', join(dir, 'missing.wasm')]],
  ])('exits 2 on %s', async (_name, args) => {
    expect((await cli(args())).code).toBe(2);
  });
});

describe('verify-batch-token CLI', () => {
  it('accepts a compliant multi-token contract', async () => {
    const text = await cli(['verify-batch-token', '--wasm', batch]);
    expect(text.code).toBe(0);
    expect(text.stdout).toContain('SEP-42 multi-token batch-transfer check');
    expect(text.stdout).toContain('required functions: 3/3 conforming');

    const json = await cli(['verify-batch-token', '--wasm', batch, '--format', 'json']);
    expect(json.code).toBe(0);
    expect((JSON.parse(json.stdout) as { ok: boolean }).ok).toBe(true);
  });

  it('exits 1 when batch entry points are missing or the file is not WASM', async () => {
    const missing = await cli(['verify-batch-token', '--wasm', batchBroken]);
    expect(missing.code).toBe(1);
    expect(missing.stdout).toContain('[multitoken/missing-function]');

    const notWasm = await cli(['verify-batch-token', '--wasm', invalid]);
    expect(notWasm.code).toBe(1);
    expect(notWasm.stdout).toContain('[multitoken/invalid-wasm]');
  });

  it.each([
    ['no --wasm', () => ['verify-batch-token']],
    ['an unknown format', () => ['verify-batch-token', '--wasm', batch, '--format', 'xml']],
    ['an unknown option', () => ['verify-batch-token', '--bogus']],
    ['a missing file', () => ['verify-batch-token', '--wasm', join(dir, 'missing.wasm')]],
  ])('exits 2 on %s', async (_name, args) => {
    expect((await cli(args())).code).toBe(2);
  });
});

describe('sep48 CLI', () => {
  it('exports canonical JSON ABI', async () => {
    const result = await cli(['sep48', 'export', '--wasm', abiOld]);
    expect(result.code).toBe(0);
    const parsed = JSON.parse(result.stdout) as { functions: { name: string }[] };
    expect(parsed.functions.map((fn) => fn.name)).toContain('transfer');
  });

  it('diffs non-breaking changes with exit 0 and JSON output', async () => {
    const result = await cli(['sep48', 'diff', abiOld, abiNew]);
    expect(result.code).toBe(0);
    expect(result.stdout).toContain('recommended bump: minor');

    const json = await cli(['sep48', 'diff', abiOld, abiNew, '--format', 'json']);
    expect(json.code).toBe(0);
    const parsed = JSON.parse(json.stdout) as { compatible: boolean; recommendedBump: string };
    expect(parsed.compatible).toBe(true);
    expect(parsed.recommendedBump).toBe('minor');
  });

  it('exits 1 when breaking ABI changes are detected', async () => {
    const result = await cli(['sep48', 'diff', abiOld, abiBreaking]);
    expect(result.code).toBe(1);
    expect(result.stdout).toContain('BREAKING CHANGES DETECTED');
    expect(result.stdout).toContain('removed-function');
  });

  it.each([
    ['no subcommand', () => ['sep48']],
    ['an unknown subcommand', () => ['sep48', 'bogus']],
    ['export without --wasm', () => ['sep48', 'export']],
    ['export with an unknown option', () => ['sep48', 'export', '--bogus']],
    [
      'export with an invalid format',
      () => ['sep48', 'export', '--wasm', abiOld, '--format', 'xml'],
    ],
    ['export of invalid WASM', () => ['sep48', 'export', '--wasm', invalid]],
    ['export of a missing file', () => ['sep48', 'export', '--wasm', join(dir, 'missing.wasm')]],
    ['diff without two files', () => ['sep48', 'diff', abiOld]],
    ['diff with --wasm', () => ['sep48', 'diff', '--wasm', abiOld]],
    ['diff of invalid WASM', () => ['sep48', 'diff', invalid, abiNew]],
    ['diff with an unknown option', () => ['sep48', 'diff', abiOld, abiNew, '--bogus']],
    ['diff of a missing file', () => ['sep48', 'diff', abiOld, join(dir, 'missing.wasm')]],
  ])('exits 2 on %s', async (_name, args) => {
    expect((await cli(args())).code).toBe(2);
  });

  it('documents the new commands in --help', async () => {
    const help = await cli(['--help']);
    expect(help.stdout).toContain('verify-sep47');
    expect(help.stdout).toContain('verify-sep50');
    expect(help.stdout).toContain('verify-batch-token');
    expect(help.stdout).toContain('sep48 export');
    expect(help.stdout).toContain('sep48 diff');
  });
});

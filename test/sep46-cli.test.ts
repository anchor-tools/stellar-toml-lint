import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { xdr } from '@stellar/stellar-base';

const run = promisify(execFile);
const here = dirname(fileURLToPath(import.meta.url));
const CLI = join(here, '..', 'dist', 'cli.js');
const FIXTURES = join(here, 'fixtures', 'sep46');
const LISTED = 'CADQOBYHA4DQOBYHA4DQOBYHA4DQOBYHA4DQOBYHA4DQOBYHA4DQP5KR';
const UNLISTED = 'CAAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQC526';

/** A minimal module whose only section is contractmetav0 with these entries. */
function contractWasm(pairs: [string, string][]): Buffer {
  const name = Buffer.from('contractmetav0');
  const body = Buffer.concat(
    pairs.map(([key, val]) => xdr.ScMetaEntry.scMetaV0(new xdr.ScMetaV0({ key, val })).toXDR()),
  );
  const payload = Buffer.concat([Buffer.from([name.length]), name, body]);
  // Every fixture here stays under 128 bytes, so the size is one LEB128 byte.
  return Buffer.concat([
    Buffer.from([0x00, 0x61, 0x73, 0x6d, 0x01, 0, 0, 0, 0x00, payload.length]),
    payload,
  ]);
}

let dir: string;
let good: string;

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
  dir = await mkdtemp(join(tmpdir(), 'sep46-cli-'));
  good = join(dir, 'good.wasm');
  await writeFile(
    good,
    contractWasm([
      ['home_domain', 'example.com'],
      ['source_repo', 'github:example/token'],
    ]),
  );
});

afterAll(async () => {
  await rm(dir, { recursive: true, force: true });
});

// These exercise the built artifact, so they depend on `npm run build`.
describe('verify-sep46', () => {
  it('proves ownership offline when the domain lists the contract', async () => {
    const r = await cli([
      'verify-sep46',
      '--wasm',
      good,
      '--contract-id',
      LISTED,
      '--mock-fixtures',
      FIXTURES,
    ]);
    expect(r.stderr).toBe('');
    expect(r.code).toBe(0);
    expect(r.stdout).toContain('ownership: proven');
  });

  it('exits 1 when the domain does not list the contract', async () => {
    const r = await cli([
      'verify-sep46',
      '--wasm',
      good,
      '--contract-id',
      UNLISTED,
      '--mock-fixtures',
      FIXTURES,
      '--format',
      'json',
    ]);
    expect(r.code).toBe(1);
    const report = JSON.parse(r.stdout) as { ownership: string; diagnostics: { rule: string }[] };
    expect(report.ownership).toBe('contradicted');
    expect(report.diagnostics.map((d) => d.rule)).toEqual(['sep46/contract-not-listed']);
  });

  it('runs without the network when no contract id is given', async () => {
    const r = await cli(['verify-sep46', '--wasm', good, '--domain', 'other.example']);
    expect(r.code).toBe(1);
    expect(r.stdout).toContain('[sep46/home-domain-mismatch]');
  });

  it('warns rather than crashes on a module without contractmetav0', async () => {
    const bare = join(dir, 'bare.wasm');
    await writeFile(bare, Buffer.from([0x00, 0x61, 0x73, 0x6d, 0x01, 0, 0, 0]));
    const r = await cli(['verify-sep46', '--wasm', bare]);
    expect(r.code).toBe(0);
    expect(r.stdout).toContain('[sep46/missing-contractmeta]');
  });

  it.each([
    ['no --wasm', () => ['verify-sep46']],
    [
      'a contract id that is not C...',
      () => ['verify-sep46', '--wasm', good, '--contract-id', 'nope'],
    ],
    ['an unknown format', () => ['verify-sep46', '--wasm', good, '--format', 'xml']],
    ['an unknown option', () => ['verify-sep46', '--bogus']],
    ['a file that does not exist', () => ['verify-sep46', '--wasm', join(dir, 'missing.wasm')]],
  ])('exits 2 on %s', async (_name, args) => {
    expect((await cli(args())).code).toBe(2);
  });
});

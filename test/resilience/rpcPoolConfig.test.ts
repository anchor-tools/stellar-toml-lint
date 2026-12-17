import { afterEach, describe, expect, it } from 'vitest';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { loadConfig, parseConfig } from '../../src/config.js';

const FILE = '/repo/.stellartomlrc.json';

describe('"rpcPool" in .stellartomlrc.json', () => {
  const dirs: string[] = [];
  afterEach(async () => {
    for (const d of dirs.splice(0)) await rm(d, { recursive: true, force: true });
  });

  it('accepts an ordered list of RPC URLs and normalizes trailing slashes', () => {
    const config = parseConfig(
      FILE,
      JSON.stringify({
        rpcPool: ['https://horizon.example/', 'https://backup.example:8000'],
        strict: true,
      }),
    );
    expect(config.rpcPool).toEqual(['https://horizon.example', 'https://backup.example:8000']);
    expect(config.strict).toBe(true);
    expect(Object.isFrozen(config.rpcPool)).toBe(true);
  });

  it('leaves rpcPool undefined when absent', () => {
    expect(parseConfig(FILE, '{}').rpcPool).toBeUndefined();
  });

  it('rejects non-array and non-string entries', () => {
    expect(() => parseConfig(FILE, JSON.stringify({ rpcPool: 'https://a.test' }))).toThrow(
      /"rpcPool" must be an array of RPC URLs/,
    );
    expect(() => parseConfig(FILE, JSON.stringify({ rpcPool: ['https://a.test', 5] }))).toThrow(
      /"rpcPool" must be an array/,
    );
  });

  it('rejects invalid, non-http, duplicate and empty pools with the file name', () => {
    expect(() => parseConfig(FILE, JSON.stringify({ rpcPool: ['nope'] }))).toThrow(
      /\/repo\/\.stellartomlrc\.json: "rpcPool" is invalid\. Invalid RPC pool URL "nope"/,
    );
    expect(() => parseConfig(FILE, JSON.stringify({ rpcPool: ['ftp://a.test'] }))).toThrow(
      /http or https/,
    );
    expect(() =>
      parseConfig(FILE, JSON.stringify({ rpcPool: ['https://a.test', 'https://a.test/'] })),
    ).toThrow(/Duplicate/);
    expect(() => parseConfig(FILE, JSON.stringify({ rpcPool: [] }))).toThrow(/at least one URL/);
  });

  it('still rejects unknown fields and lists rpcPool as a known one', () => {
    expect(() => parseConfig(FILE, JSON.stringify({ rpcPools: [] }))).toThrow(/Expected .*rpcPool/);
  });

  it('is found by loadConfig walking up from a directory', async () => {
    const dir = await mkdtemp(join(tmpdir(), 'rpc-pool-config-'));
    dirs.push(dir);
    await writeFile(
      join(dir, '.stellartomlrc.json'),
      JSON.stringify({ rpcPool: ['https://a.test'] }),
    );
    expect((await loadConfig(dir)).rpcPool).toEqual(['https://a.test']);
  });
});

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import {
  CACHE_STORE_VERSION,
  DEFAULT_CACHE_LOCATION,
  DEFAULT_CACHE_STRATEGY,
  DEFAULT_LINTER_VERSION,
  IncrementalLintCache,
  computeCacheKey,
  computeConfigHash,
  computeContentHash,
  computeMetadataHash,
  errorMessage,
  isCacheBypassed,
} from '../src/cli/lintCache.js';
import type { LintResult } from '../src/types.js';

const makeResult = (ok = true): LintResult => ({
  diagnostics: [],
  ok,
  counts: { error: 0, warning: 0, info: 0 },
  parsed: { VERSION: '1.0' },
});

let tempDir: string;
let cachePath: string;
let stderrSpy: ReturnType<typeof vi.spyOn>;

beforeEach(async () => {
  tempDir = await mkdtemp(join(tmpdir(), 'lintcache-test-'));
  cachePath = join(tempDir, '.stellartomllintcache');
  stderrSpy = vi.spyOn(process.stderr, 'write').mockImplementation(() => true);
});

afterEach(async () => {
  vi.restoreAllMocks();
  await rm(tempDir, { recursive: true, force: true });
});

function warnings(): string {
  return stderrSpy.mock.calls.map((call: unknown[]) => String(call[0])).join('');
}

describe('hash helpers', () => {
  it('hashes strings and buffers consistently', () => {
    expect(computeContentHash('same')).toBe(computeContentHash(Buffer.from('same')));
    expect(computeContentHash('same')).toHaveLength(64);
    expect(computeContentHash('a')).not.toBe(computeContentHash('b'));
  });

  it('hashes metadata fingerprints', () => {
    const hash = computeMetadataHash({ mtimeMs: 1234, size: 10 });
    expect(hash).toHaveLength(64);
    expect(hash).toBe(computeMetadataHash({ size: 10, mtimeMs: 1234 }));
    expect(hash).not.toBe(computeMetadataHash({ mtimeMs: 1234, size: 11 }));
    expect(hash).not.toBe(computeMetadataHash({ mtimeMs: 1235, size: 10 }));
  });

  it('normalizes configs so key order does not matter', () => {
    const a = computeConfigHash({ b: 2, a: { d: [3, 1], c: 'x' } });
    const b = computeConfigHash({ a: { c: 'x', d: [3, 1] }, b: 2 });
    expect(a).toBe(b);
    expect(a).toHaveLength(64);
    expect(computeConfigHash({ a: 1 })).not.toBe(computeConfigHash({ a: 2 }));
  });

  it('handles null, undefined, primitives, dates and arrays', () => {
    for (const value of [
      null,
      undefined,
      42,
      'text',
      [1, 2, 3],
      new Date('2020-01-01T00:00:00.000Z'),
    ]) {
      expect(computeConfigHash(value)).toHaveLength(64);
    }
    expect(computeConfigHash(undefined)).not.toBe(computeConfigHash(null));
  });

  it('handles BigInt, functions, symbols and circular references', () => {
    const circular: Record<string, unknown> = { a: 1 };
    circular.self = circular;
    for (const value of [
      { n: 1n },
      () => undefined,
      Symbol('tag'),
      circular,
      { fn: function named() {}, sym: Symbol('x'), undef: undefined },
    ]) {
      expect(computeConfigHash(value)).toHaveLength(64);
    }
    expect(computeConfigHash(circular)).toBe(computeConfigHash(circular));
  });

  it('falls back to String() when normalization throws', () => {
    const hostile = new Proxy(
      {},
      {
        ownKeys() {
          throw new Error('no keys for you');
        },
      },
    );
    expect(computeConfigHash(hostile)).toHaveLength(64);
  });

  it('computes composite keys from content, config and version', () => {
    const key = computeCacheKey('c', 'g', '1.0.0');
    expect(key).toBe(computeCacheKey('c', 'g', '1.0.0'));
    expect(key).toHaveLength(64);
    expect(key).not.toBe(computeCacheKey('c2', 'g', '1.0.0'));
    expect(key).not.toBe(computeCacheKey('c', 'g2', '1.0.0'));
    expect(key).not.toBe(computeCacheKey('c', 'g', '2.0.0'));
  });
});

describe('isCacheBypassed', () => {
  it('bypasses live network and explicit no-cache modes', () => {
    expect(isCacheBypassed({ domain: 'example.com' })).toBe(true);
    expect(isCacheBypassed({ domain: '' })).toBe(false);
    expect(isCacheBypassed({ checkNetwork: true })).toBe(true);
    expect(isCacheBypassed({ checkNetwork: false })).toBe(false);
    expect(isCacheBypassed({ noCache: true })).toBe(true);
    expect(isCacheBypassed({ noCache: false })).toBe(false);
    expect(isCacheBypassed({ cache: false })).toBe(true);
    expect(isCacheBypassed({ cache: true })).toBe(false);
    expect(isCacheBypassed({})).toBe(false);
  });
});

describe('IncrementalLintCache construction', () => {
  it('accepts a path string or options object and applies defaults', () => {
    const fromString = new IncrementalLintCache(cachePath);
    expect(fromString.getLocation()).toBe(cachePath);
    expect(fromString.getStrategy()).toBe(DEFAULT_CACHE_STRATEGY);
    expect(fromString.version).toBe(DEFAULT_LINTER_VERSION);

    const fromOptions = new IncrementalLintCache({
      location: cachePath,
      strategy: 'metadata',
      version: '9.9.9',
    });
    expect(fromOptions.getLocation()).toBe(cachePath);
    expect(fromOptions.getStrategy()).toBe('metadata');
    expect(fromOptions.version).toBe('9.9.9');

    const defaults = new IncrementalLintCache();
    expect(defaults.getLocation()).toContain(DEFAULT_CACHE_LOCATION);
    expect(defaults.getStrategy()).toBe('content');

    const emptyOptions = new IncrementalLintCache({});
    expect(emptyOptions.getLocation()).toBe(defaults.getLocation());
  });
});

describe('IncrementalLintCache loading', () => {
  it('loads a valid store', async () => {
    await writeFile(
      cachePath,
      JSON.stringify({ version: CACHE_STORE_VERSION, entries: {} }),
      'utf8',
    );
    const cache = new IncrementalLintCache(cachePath);
    await cache.load();
    expect(cache.loaded).toBe(true);
    expect(cache.store.version).toBe(CACHE_STORE_VERSION);
    expect(warnings()).toBe('');
  });

  it('silently starts empty when the cache file does not exist', async () => {
    const cache = new IncrementalLintCache(join(tempDir, 'missing.json'));
    await cache.load();
    expect(cache.loaded).toBe(true);
    expect(Object.keys(cache.store.entries)).toHaveLength(0);
    expect(warnings()).toBe('');
  });

  it('warns and rebuilds when the cache path is unreadable', async () => {
    const dirAsFile = join(tempDir, 'cache-dir');
    await mkdir(dirAsFile);
    const cache = new IncrementalLintCache(dirAsFile);
    await cache.load();
    expect(cache.loaded).toBe(true);
    expect(Object.keys(cache.store.entries)).toHaveLength(0);
    expect(warnings()).toContain('could not read cache file');
  });

  it('warns and recovers from corrupted JSON', async () => {
    await writeFile(cachePath, '{not json', 'utf8');
    const cache = new IncrementalLintCache(cachePath);
    await cache.load();
    expect(cache.loaded).toBe(true);
    expect(Object.keys(cache.store.entries)).toHaveLength(0);
    expect(warnings()).toContain('corrupted cache file');
  });

  it('rejects invalid store shapes and rebuilds cleanly', async () => {
    for (const payload of [
      'null',
      'true',
      '[]',
      JSON.stringify({ version: 99, entries: {} }),
      JSON.stringify({ version: CACHE_STORE_VERSION }),
      JSON.stringify({ version: CACHE_STORE_VERSION, entries: null }),
      JSON.stringify({ version: CACHE_STORE_VERSION, entries: [] }),
    ]) {
      await writeFile(cachePath, payload, 'utf8');
      const cache = new IncrementalLintCache(cachePath);
      await cache.load();
      expect(cache.loaded).toBe(true);
      expect(Object.keys(cache.store.entries)).toHaveLength(0);
    }
    expect(warnings()).toContain('invalid cache file');
  });

  it('does not read or write when noCache is set', async () => {
    await writeFile(cachePath, 'corrupted', 'utf8');
    const cache = new IncrementalLintCache({ location: cachePath, noCache: true });
    await cache.load();
    expect(cache.loaded).toBe(true);
    expect(warnings()).toBe('');
  });

  it('ensureLoaded only loads once', async () => {
    const cache = new IncrementalLintCache(cachePath);
    expect(cache.loaded).toBe(false);
    await cache.ensureLoaded();
    expect(cache.loaded).toBe(true);

    await writeFile(cachePath, JSON.stringify({ version: CACHE_STORE_VERSION, entries: {} }));
    cache.store.entries['manual'] = {
      key: 'manual',
      filePath: '',
      contentHash: '',
      configHash: '',
      linterVersion: cache.version,
      result: makeResult(),
      timestamp: 1,
    };
    await cache.ensureLoaded();
    expect(Object.hasOwn(cache.store.entries, 'manual')).toBe(true);
  });
});

describe('IncrementalLintCache get/set', () => {
  it('returns a hit for matching composite keys', async () => {
    const cache = new IncrementalLintCache(cachePath);
    await cache.load();
    const result = makeResult();
    const contentHash = computeContentHash('content');
    const configHash = computeConfigHash({ rules: {} });
    cache.set('file.toml', contentHash, configHash, result);

    expect(cache.get('file.toml', contentHash, configHash)).toEqual(result);
    expect(cache.getHits()).toBe(1);
    expect(cache.getMisses()).toBe(0);
  });

  it('returns a miss for changed content, config or version', async () => {
    const cache = new IncrementalLintCache({ location: cachePath, version: '1.0.0' });
    await cache.load();
    const result = makeResult();
    const contentHash = computeContentHash('content v1');
    const configHash1 = computeConfigHash({ rules: { a: 'error' } });
    cache.set('file.toml', contentHash, configHash1, result);
    await cache.save();

    const reloaded = new IncrementalLintCache({ location: cachePath, version: '1.0.0' });
    await reloaded.load();
    expect(reloaded.get('file.toml', computeContentHash('content v1'), configHash1)).toEqual(
      result,
    );
    expect(
      reloaded.get('file.toml', computeContentHash('content v2'), configHash1),
    ).toBeUndefined();
    expect(
      reloaded.get(
        'file.toml',
        computeContentHash('content v1'),
        computeConfigHash({ rules: { a: 'warning' } }),
      ),
    ).toBeUndefined();

    const newerVersion = new IncrementalLintCache({ location: cachePath, version: '2.0.0' });
    await newerVersion.load();
    expect(newerVersion.get('file.toml', contentHash, configHash1)).toBeUndefined();
    expect(newerVersion.getMisses()).toBe(1);
  });

  it('supports raw key storage and ignores prototype keys', async () => {
    const cache = new IncrementalLintCache(cachePath);
    await cache.load();
    const result = makeResult();
    cache.set('my-key', result);
    cache.set('string-key', 'not-a-result' as never);

    expect(cache.get('my-key')).toEqual(result);
    expect(cache.store.entries['string-key']?.result).toBe('not-a-result');
    expect(cache.get('toString')).toBeUndefined();
    expect(cache.get('missing-key')).toBeUndefined();
  });

  it('treats malformed stored entries as misses', async () => {
    const cache = new IncrementalLintCache(cachePath);
    await cache.load();
    cache.store.entries['null-entry'] = null as unknown as never;
    cache.store.entries['primitive-entry'] = 'nope' as unknown as never;

    expect(cache.get('null-entry')).toBeUndefined();
    expect(cache.get('primitive-entry')).toBeUndefined();
    expect(cache.getMisses()).toBe(2);
  });

  it('counts every lookup as a miss when noCache is set', async () => {
    const cache = new IncrementalLintCache({ location: cachePath, noCache: true });
    await cache.load();
    cache.set('file.toml', 'hash', 'config', makeResult());
    expect(cache.get('file.toml', 'hash', 'config')).toBeUndefined();
    expect(cache.getMisses()).toBe(1);
  });

  it('resets and reports hit/miss counters', async () => {
    const cache = new IncrementalLintCache(cachePath);
    await cache.load();
    cache.set('file.toml', 'hash', 'config', makeResult());
    cache.get('file.toml', 'hash', 'config');
    cache.get('file.toml', 'other', 'config');
    expect(cache.getHits()).toBe(1);
    expect(cache.getMisses()).toBe(1);
    expect(cache.reportStats()).toBe('Cache: 1 hit(s), 1 miss(es)');

    cache.resetStats();
    expect(cache.getHits()).toBe(0);
    expect(cache.getMisses()).toBe(0);
    expect(cache.reportStats()).toBe('Cache: 0 hit(s), 0 miss(es)');
  });

  it('computes keys and supports lazy getCached/setCached', async () => {
    const cache = new IncrementalLintCache({ location: cachePath, version: '1.0.0' });
    const key = cache.computeKey('file.toml', 'content', { rules: {} });
    expect(key).toHaveLength(64);

    expect(await cache.getCached('file.toml', 'content', { rules: {} })).toBeUndefined();
    const result = makeResult(false);
    await cache.setCached('file.toml', 'content', { rules: {} }, result);
    expect(await cache.getCached('file.toml', 'content', { rules: {} })).toEqual(result);
    expect(cache.getHits()).toBe(1);
  });
});

describe('IncrementalLintCache persistence', () => {
  it('writes the cache atomically and reloads it', async () => {
    const cache = new IncrementalLintCache({ location: cachePath, version: '1.0.0' });
    await cache.load();
    const result = makeResult();
    const contentHash = computeContentHash('content');
    const configHash = computeConfigHash({ rules: {} });
    cache.set('file.toml', contentHash, configHash, result);
    await cache.save();

    const persisted = JSON.parse(await readFile(cachePath, 'utf8'));
    expect(persisted.version).toBe(CACHE_STORE_VERSION);
    expect(Object.keys(persisted.entries)).toHaveLength(1);

    const reloaded = new IncrementalLintCache({ location: cachePath, version: '1.0.0' });
    await reloaded.load();
    expect(reloaded.get('file.toml', contentHash, configHash)).toEqual(result);
  });

  it('skips writes when clean or noCache', async () => {
    const clean = new IncrementalLintCache(cachePath);
    await clean.load();
    await clean.save();
    await expect(readFile(cachePath, 'utf8')).rejects.toThrow();

    const disabled = new IncrementalLintCache({ location: cachePath, noCache: true });
    disabled.set('key', makeResult());
    await disabled.save();
    await expect(readFile(cachePath, 'utf8')).rejects.toThrow();
  });

  it('warns and cleans up the temp file when rename fails', async () => {
    const targetDir = join(tempDir, 'existing-dir');
    await mkdir(targetDir);
    const cache = new IncrementalLintCache(targetDir);
    cache.set('key', makeResult());
    await cache.save();
    expect(warnings()).toContain('could not write cache file');
  });

  it('warns when the cache path cannot be created', async () => {
    const blocker = join(tempDir, 'blocker');
    await writeFile(blocker, 'not a directory', 'utf8');
    const cache = new IncrementalLintCache(join(blocker, 'cache.json'));
    cache.set('key', makeResult());
    await cache.save();
    expect(warnings()).toContain('could not write cache file');
  });

  it('clears entries on disk', async () => {
    const cache = new IncrementalLintCache(cachePath);
    await cache.load();
    cache.set('key', makeResult());
    await cache.save();
    cache.set('other', makeResult());
    await cache.clear();
    expect(cache.get('key')).toBeUndefined();
    expect(cache.get('other')).toBeUndefined();

    const reloaded = new IncrementalLintCache(cachePath);
    await reloaded.load();
    expect(Object.keys(reloaded.store.entries)).toHaveLength(0);
  });

  it('recovers from a corrupted file and then persists new entries', async () => {
    await writeFile(cachePath, '{broken', 'utf8');
    const cache = new IncrementalLintCache(cachePath);
    await cache.load();
    expect(warnings()).toContain('corrupted cache file');

    const result = makeResult();
    cache.set('file.toml', 'content', 'config', result);
    await cache.save();

    const reloaded = new IncrementalLintCache(cachePath);
    await reloaded.load();
    expect(reloaded.get('file.toml', 'content', 'config')).toEqual(result);
  });
});

describe('errorMessage', () => {
  it('returns Error messages and stringifies other values', () => {
    expect(errorMessage(new Error('boom'))).toBe('boom');
    expect(errorMessage('plain')).toBe('plain');
    expect(errorMessage(42)).toBe('42');
  });
});

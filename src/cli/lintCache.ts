/**
 * Incremental content-hash lint cache.
 *
 * ESLint-style cache that skips re-linting files whose content (or metadata),
 * effective config/policy, and linter version are unchanged. Persisted in
 * `.stellartomllintcache` (JSON) using atomic temp-file + rename writes so
 * concurrent runs never corrupt the cache file.
 *
 * Cache is bypassed for live network checks (--domain, --check-network) and
 * when --no-cache is active, since remote state can change even if local
 * files did not.
 */

import { createHash, randomBytes } from 'node:crypto';
import { mkdir, readFile, rename, unlink, writeFile } from 'node:fs/promises';
import { dirname, resolve } from 'node:path';
import type { LintResult } from '../types.js';

/** Default cache file name. */
export const DEFAULT_CACHE_LOCATION = '.stellartomllintcache';

/** Default cache strategy. */
export const DEFAULT_CACHE_STRATEGY = 'content' as const;

/** Default linter version used when the caller does not supply one. */
export const DEFAULT_LINTER_VERSION = '0.1.0';

/** Current persistable store format version. */
export const CACHE_STORE_VERSION = 1;

/** Cache strategy type. */
export type CacheStrategy = typeof DEFAULT_CACHE_STRATEGY | 'metadata';

/** File metadata used by the metadata cache strategy. */
export interface FileMetadata {
  mtimeMs: number;
  size: number;
}

/** A single cached lint result. */
export interface LintCacheEntry {
  /** Composite cache key. */
  key: string;
  /** Target file path (for diagnostics/display). */
  filePath: string;
  /** SHA-256 of the file content (or metadata fingerprint). */
  contentHash: string;
  /** SHA-256 of the normalized effective config/policy. */
  configHash: string;
  /** stellar-toml-lint package version. */
  linterVersion: string;
  /** The cached lint result. */
  result: LintResult;
  /** Unix timestamp (ms) when cached. */
  timestamp: number;
}

/** The persisted cache store. */
export interface LintCacheStore {
  /** Store format version. */
  version: number;
  /** Map of composite key -> cached entry. */
  entries: Record<string, LintCacheEntry>;
}

/** Options for IncrementalLintCache. */
export interface IncrementalLintCacheOptions {
  /** Path to the cache file. Defaults to .stellartomllintcache in cwd. */
  location?: string;
  /** Cache strategy: 'content' (hash-based) or 'metadata' (mtime-based). */
  strategy?: CacheStrategy;
  /** stellar-toml-lint package version. */
  version?: string;
  /** Whether caching is disabled. */
  noCache?: boolean;
}

/** Inputs that decide whether the cache must be bypassed for a run. */
export interface CacheBypassOptions {
  domain?: string;
  checkNetwork?: boolean;
  noCache?: boolean;
  cache?: boolean;
}

/** Compute SHA-256 hash of file content. */
export function computeContentHash(content: string | Buffer): string {
  return createHash('sha256').update(content).digest('hex');
}

/** Compute SHA-256 fingerprint of file metadata (size + mtime). */
export function computeMetadataHash(metadata: FileMetadata): string {
  return createHash('sha256').update(`${metadata.size}:${metadata.mtimeMs}`).digest('hex');
}

function normalizeValue(value: unknown, seen: WeakSet<object>): unknown {
  if (value === undefined) return '[undefined]';
  if (typeof value === 'bigint') return `${value.toString()}n`;
  if (typeof value === 'function') return `[function ${value.name}]`;
  if (typeof value === 'symbol') return value.toString();
  if (value === null || typeof value !== 'object') return value;
  if (value instanceof Date) return value.toISOString();
  if (seen.has(value)) return '[Circular]';
  seen.add(value);

  let normalized: unknown;
  if (Array.isArray(value)) {
    normalized = value.map((item) => normalizeValue(item, seen));
  } else {
    const sorted: Record<string, unknown> = {};
    for (const key of Object.keys(value as Record<string, unknown>).sort()) {
      sorted[key] = normalizeValue((value as Record<string, unknown>)[key], seen);
    }
    normalized = sorted;
  }

  seen.delete(value);
  return normalized;
}

/**
 * Compute SHA-256 hash of a normalized config/policy object.
 *
 * Key order, undefined, functions, symbols, BigInt and circular references
 * all normalize to a stable representation so equivalent configs hash alike.
 */
export function computeConfigHash(config: unknown): string {
  let normalized: string;
  try {
    normalized = JSON.stringify(normalizeValue(config, new WeakSet<object>())) as string;
  } catch {
    normalized = String(config);
  }
  return createHash('sha256').update(normalized).digest('hex');
}

/** Compute the composite cache key from content, config, and version hashes. */
export function computeCacheKey(contentHash: string, configHash: string, version: string): string {
  return createHash('sha256').update(`${contentHash}:${configHash}:${version}`).digest('hex');
}

/** Determine whether caching should be bypassed for this run. */
export function isCacheBypassed(options: CacheBypassOptions): boolean {
  if (options.noCache === true) return true;
  if (options.cache === false) return true;
  if (options.domain !== undefined && options.domain !== '') return true;
  if (options.checkNetwork === true) return true;
  return false;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function isCacheStore(value: unknown): value is LintCacheStore {
  return isRecord(value) && value.version === CACHE_STORE_VERSION && isRecord(value.entries);
}

function emptyStore(): LintCacheStore {
  return { version: CACHE_STORE_VERSION, entries: {} };
}

export function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

/** Incremental content-hash lint cache. */
export class IncrementalLintCache {
  public store: LintCacheStore;
  public loaded: boolean;
  public version: string;
  private readonly location: string;
  private readonly strategy: CacheStrategy;
  private readonly noCache: boolean;
  private dirty: boolean;
  private hits: number;
  private misses: number;

  constructor(options?: IncrementalLintCacheOptions | string) {
    const opts: IncrementalLintCacheOptions =
      typeof options === 'string' ? { location: options } : (options ?? {});

    this.location = resolve(opts.location ?? DEFAULT_CACHE_LOCATION);
    this.strategy = opts.strategy ?? DEFAULT_CACHE_STRATEGY;
    this.version = opts.version ?? DEFAULT_LINTER_VERSION;
    this.noCache = opts.noCache === true;
    this.store = emptyStore();
    this.loaded = false;
    this.dirty = false;
    this.hits = 0;
    this.misses = 0;
  }

  /**
   * Load the cache from disk. Never throws on corrupted or unreadable files:
   * it warns and rebuilds from an empty store.
   */
  async load(): Promise<void> {
    if (this.noCache) {
      this.store = emptyStore();
      this.loaded = true;
      return;
    }

    let raw: string;
    try {
      raw = await readFile(this.location, 'utf8');
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== 'ENOENT') {
        process.stderr.write(
          `Warning: could not read cache file ${this.location}: ${errorMessage(error)}; rebuilding cache.\n`,
        );
      }
      this.store = emptyStore();
      this.loaded = true;
      return;
    }

    try {
      const parsed: unknown = JSON.parse(raw);
      if (isCacheStore(parsed)) {
        this.store = parsed;
      } else {
        process.stderr.write(`Warning: invalid cache file ${this.location}; rebuilding cache.\n`);
        this.store = emptyStore();
      }
    } catch {
      process.stderr.write(`Warning: corrupted cache file ${this.location}; rebuilding cache.\n`);
      this.store = emptyStore();
    }
    this.loaded = true;
  }

  /** Ensure the cache is loaded. */
  async ensureLoaded(): Promise<void> {
    if (!this.loaded) await this.load();
  }

  /** Get a cached result by composite key or by (file, content, config) tuple. */
  get(key: string): LintResult | undefined;
  get(filePath: string, contentHash: string, configHash: string): LintResult | undefined;
  get(keyOrPath: string, contentHash?: string, configHash?: string): LintResult | undefined {
    if (this.noCache) {
      this.misses++;
      return undefined;
    }

    const key =
      contentHash !== undefined
        ? computeCacheKey(contentHash, configHash as string, this.version)
        : keyOrPath;
    const entry = Object.hasOwn(this.store.entries, key) ? this.store.entries[key] : undefined;
    if (entry !== undefined && entry !== null && typeof entry === 'object') {
      this.hits++;
      return entry.result;
    }
    this.misses++;
    return undefined;
  }

  /** Store a result by composite key or by (file, content, config) tuple. */
  set(key: string, result: LintResult): void;
  set(filePath: string, contentHash: string, configHash: string, result: LintResult): void;
  set(
    keyOrPath: string,
    contentHashOrResult: string | LintResult,
    configHash?: string,
    result?: LintResult,
  ): void {
    if (this.noCache) return;

    let key: string;
    let entry: LintCacheEntry;

    if (typeof contentHashOrResult === 'string' && result !== undefined) {
      const config = configHash as string;
      key = computeCacheKey(contentHashOrResult, config, this.version);
      entry = {
        key,
        filePath: keyOrPath,
        contentHash: contentHashOrResult,
        configHash: config,
        linterVersion: this.version,
        result: result as LintResult,
        timestamp: Date.now(),
      };
    } else {
      key = keyOrPath;
      entry = {
        key,
        filePath: '',
        contentHash: '',
        configHash: '',
        linterVersion: this.version,
        result: contentHashOrResult as LintResult,
        timestamp: Date.now(),
      };
    }

    this.store.entries[key] = entry;
    this.dirty = true;
  }

  /** Persist the cache to disk using atomic temp-file + rename. */
  async save(): Promise<void> {
    if (this.noCache || !this.dirty) return;

    const tmpPath = `${this.location}.${process.pid}.${randomBytes(6).toString('hex')}.tmp`;
    try {
      await mkdir(dirname(this.location), { recursive: true });
      await writeFile(tmpPath, `${JSON.stringify(this.store, null, 2)}\n`, 'utf8');
      await rename(tmpPath, this.location);
      this.dirty = false;
    } catch (error) {
      try {
        await unlink(tmpPath);
      } catch {
        // The temp file may not exist when directory creation or write failed.
      }
      process.stderr.write(
        `Warning: could not write cache file ${this.location}: ${errorMessage(error)}\n`,
      );
    }
  }

  /** Clear all cache entries and persist the empty store. */
  async clear(): Promise<void> {
    this.store = emptyStore();
    this.dirty = true;
    await this.save();
  }

  /** Get cache hit count. */
  getHits(): number {
    return this.hits;
  }

  /** Get cache miss count. */
  getMisses(): number {
    return this.misses;
  }

  /** Reset hit/miss counters. */
  resetStats(): void {
    this.hits = 0;
    this.misses = 0;
  }

  /** Get the cache location. */
  getLocation(): string {
    return this.location;
  }

  /** Get the cache strategy. */
  getStrategy(): CacheStrategy {
    return this.strategy;
  }

  /** Compute a cache key for a file (instance method using configured version). */
  computeKey(_filePath: string, content: string, config: unknown): string {
    return computeCacheKey(computeContentHash(content), computeConfigHash(config), this.version);
  }

  /** Convenience lookup that computes hashes internally and loads lazily. */
  async getCached(
    filePath: string,
    content: string,
    config: unknown,
  ): Promise<LintResult | undefined> {
    await this.ensureLoaded();
    return this.get(this.computeKey(filePath, content, config));
  }

  /** Convenience store that computes hashes internally and loads lazily. */
  async setCached(
    filePath: string,
    content: string,
    config: unknown,
    result: LintResult,
  ): Promise<void> {
    await this.ensureLoaded();
    this.set(filePath, computeContentHash(content), computeConfigHash(config), result);
  }

  /** Report cache stats (for verbose mode). */
  reportStats(): string {
    return `Cache: ${this.hits} hit(s), ${this.misses} miss(es)`;
  }
}

// Re-export types used by callers that only import from this module.
export type { LintResult };

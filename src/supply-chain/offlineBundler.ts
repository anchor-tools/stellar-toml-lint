/**
 * Air-gapped audit bundles.
 *
 * Banks and custodians lint `stellar.toml` on networks with no internet access.
 * A bundle carries everything such a run needs across the gap in one file: the
 * document, the configuration, the Tier-1 catalog snapshot, the SEP-1 schema,
 * and any pre-recorded network responses.
 *
 * Every entry is covered by a SHA-256 manifest, and the manifest itself has a
 * digest. The manifest detects corruption, but someone who can edit a bundle
 * can also recompute it, so proof of origin needs the digest to travel
 * separately: compare it through {@link VerifyBundleOptions.expectedDigest}.
 *
 * The same inputs always produce the same bytes, so two people can build a
 * bundle independently and compare digests.
 */
import { createHash } from 'node:crypto';
import { gunzipSync, gzipSync } from 'node:zlib';
import { parseConfig } from '../config.js';
import { finalize, lint } from '../lint.js';
import { fixtureCandidates, fixtureResponse, parseFixture } from '../mock-fixtures.js';
import { checkNetworkAccounts } from '../network-checks.js';
import { DEFAULT_TIER1_CATALOG, parseTier1Catalog } from '../overlay/tier1Catalog.js';
import { getTomlJsonSchema } from '../schema.js';
import type { LintResult } from '../types.js';
import { withNetworkBlocked } from './networkGuard.js';
import { printable } from './printable.js';

export const BUNDLE_FORMAT = 'stellar-toml-lint/offline-bundle';
export const BUNDLE_VERSION = 1;
/** A catalog snapshot, or bundle, older than this draws a freshness warning. */
export const DEFAULT_MAX_AGE_DAYS = 30;

/** Fixed locations of the entries the runner itself reads. */
export const BUNDLE_PATHS = {
  toml: 'stellar.toml',
  config: 'config/.stellartomlrc.json',
  catalog: 'catalog/tier1.json',
  schema: 'schema/sep-0001.schema.json',
} as const;

/** Cap on the decompressed size, so a small hostile file cannot exhaust memory. */
const MAX_BUNDLE_BYTES = 256 * 1024 * 1024;
const DAY_MS = 86_400_000;

export interface BundleInput {
  /** The `stellar.toml` to audit. */
  toml: string | Uint8Array;
  /** Contents of `.stellartomlrc.json`. */
  config?: string;
  /** Tier-1 catalog as parsed JSON. Defaults to the snapshot shipped with the linter. */
  tier1Catalog?: unknown;
  /** Recorded responses by path, in the `--mock-fixtures` layout (`horizon/accounts/G....json`). */
  fixtures?: Record<string, string | Uint8Array>;
  /** HAR captures by file name. */
  hars?: Record<string, string | Uint8Array>;
  /** Anything else to carry across, such as ISO code tables. */
  extras?: Record<string, string | Uint8Array>;
  /** ISO-8601 build time. Left out by default, since it would make every bundle unique. */
  createdAt?: string;
}

export interface BundleManifest {
  algorithm: 'sha256';
  files: Record<string, { sha256: string; size: number }>;
}

export interface PackedBundle {
  bytes: Buffer;
  /** SHA-256 of the canonical manifest; independent of gzip settings. */
  digest: string;
  manifest: BundleManifest;
}

export interface VerifyBundleOptions {
  /** Digest obtained out of band. A bundle with any other digest is rejected. */
  expectedDigest?: string;
  maxAgeDays?: number;
  now?: Date;
}

export interface BundleVerification {
  /** `false` when any entry fails its integrity check. */
  ok: boolean;
  digest: string;
  issues: string[];
  /** Freshness warnings; they do not affect `ok`. */
  warnings: string[];
  /** Entry contents. Empty unless every check passed. */
  entries: Map<string, Buffer>;
}

export interface OfflineRunResult {
  verification: BundleVerification;
  /** Absent when verification failed, since nothing was executed. */
  result?: LintResult;
  /** Network calls that were attempted and blocked. */
  blockedAttempts: string[];
  ok: boolean;
}

function sha256(data: Uint8Array | string): string {
  return createHash('sha256').update(data).digest('hex');
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

/** Sorted by code unit, not by locale, so the order is the same on every machine. */
function sortedKeys(value: object): string[] {
  return Object.keys(value).sort();
}

/** An entry path must stay relative when extracted, on Windows as well as Unix. */
function isSafePath(path: string): boolean {
  return (
    !/[\\:\p{Cc}]/u.test(path) &&
    path.split('/').every((part) => !['', '.', '..', '__proto__'].includes(part))
  );
}

function canonicalManifest(files: BundleManifest['files']): string {
  return JSON.stringify(
    sortedKeys(files).map((path) => [path, files[path]?.sha256, files[path]?.size]),
  );
}

function bundleDigest(files: BundleManifest['files'], createdAt: unknown): string {
  return sha256(
    JSON.stringify([BUNDLE_FORMAT, BUNDLE_VERSION, createdAt ?? null]) + canonicalManifest(files),
  );
}

export class OfflineAuditBundler {
  /** Packs the inputs into a deterministic, gzip-compressed JSON bundle. */
  pack(input: BundleInput): PackedBundle {
    // Fail while the operator can still fix it, not on the far side of the gap.
    if (input.config !== undefined) parseConfig('config', input.config);
    if (input.createdAt !== undefined && Number.isNaN(Date.parse(input.createdAt))) {
      throw new Error(`Invalid creation time "${input.createdAt}"`);
    }
    const catalog = parseTier1Catalog(input.tier1Catalog ?? DEFAULT_TIER1_CATALOG);
    for (const [name, har] of Object.entries(input.hars ?? {})) parseHar(name, har);

    const json = (value: unknown): string => `${JSON.stringify(value, null, 2)}\n`;
    const contents: Record<string, string | Uint8Array> = {
      [BUNDLE_PATHS.toml]: input.toml,
      [BUNDLE_PATHS.catalog]: json(catalog),
      [BUNDLE_PATHS.schema]: json(getTomlJsonSchema()),
      ...(input.config === undefined ? {} : { [BUNDLE_PATHS.config]: input.config }),
    };
    for (const group of ['fixtures', 'hars', 'extras'] as const) {
      for (const [name, data] of Object.entries(input[group] ?? {})) {
        if (!isSafePath(name)) throw new Error(`Unsafe bundle path "${printable(name)}"`);
        contents[`${group}/${name}`] = data;
      }
    }

    const files: BundleManifest['files'] = {};
    const entries: Record<string, string> = {};
    for (const path of sortedKeys(contents)) {
      const data = Buffer.from(contents[path] as string);
      files[path] = { sha256: sha256(data), size: data.length };
      entries[path] = data.toString('base64');
    }
    const manifest: BundleManifest = { algorithm: 'sha256', files };
    const digest = bundleDigest(files, input.createdAt);
    const bytes = gzipSync(
      JSON.stringify({
        format: BUNDLE_FORMAT,
        version: BUNDLE_VERSION,
        ...(input.createdAt === undefined ? {} : { createdAt: input.createdAt }),
        digest,
        manifest,
        entries,
      }),
      { level: 9 },
    );
    // Byte 9 of a gzip header names the operating system; 255 means "unknown".
    bytes[9] = 255;
    return { bytes, digest, manifest };
  }

  /** Checks every entry against the manifest. Never throws on a malformed bundle. */
  verify(bytes: Uint8Array, options: VerifyBundleOptions = {}): BundleVerification {
    const issues: string[] = [];
    const failed = (digest: string): BundleVerification => ({
      ok: false,
      digest,
      issues,
      warnings: [],
      entries: new Map(),
    });

    let bundle: unknown;
    try {
      bundle = JSON.parse(
        gunzipSync(bytes, { maxOutputLength: MAX_BUNDLE_BYTES }).toString('utf8'),
      );
    } catch (error) {
      issues.push(`Not a readable bundle: ${(error as Error).message}`);
      return failed('');
    }
    if (!isRecord(bundle) || bundle.format !== BUNDLE_FORMAT) {
      issues.push('Not a stellar-toml-lint offline bundle');
      return failed('');
    }
    if (bundle.version !== BUNDLE_VERSION) {
      issues.push(`Unsupported bundle version ${JSON.stringify(bundle.version)}`);
      return failed('');
    }
    const { manifest, entries: encoded, createdAt } = bundle;
    if (!isRecord(manifest) || !isRecord(manifest.files) || !isRecord(encoded)) {
      issues.push('The bundle has no manifest or no entries');
      return failed('');
    }

    const files: BundleManifest['files'] = {};
    const entries = new Map<string, Buffer>();
    for (const path of sortedKeys({ ...manifest.files, ...encoded })) {
      const expected = manifest.files[path];
      const content = encoded[path];
      if (!isSafePath(path)) {
        issues.push(`Unsafe entry path "${path}"`);
      } else if (!isRecord(expected)) {
        issues.push(`${path} is not listed in the manifest`);
      } else if (typeof content !== 'string') {
        issues.push(`${path} is listed in the manifest but missing from the bundle`);
      } else {
        const data = Buffer.from(content, 'base64');
        const actual = { sha256: sha256(data), size: data.length };
        if (expected.sha256 !== actual.sha256 || expected.size !== actual.size) {
          issues.push(`${path} does not match its SHA-256 digest`);
        }
        files[path] = actual;
        entries.set(path, data);
      }
    }
    for (const path of [BUNDLE_PATHS.toml, BUNDLE_PATHS.catalog, BUNDLE_PATHS.schema]) {
      if (!Object.hasOwn(encoded, path)) issues.push(`Required entry ${path} is missing`);
    }

    // Computed from the contents, so it cannot merely repeat what the file claims.
    const digest = bundleDigest(files, createdAt);
    if (bundle.digest !== digest) issues.push('The bundle digest does not match its contents');
    if (
      options.expectedDigest !== undefined &&
      options.expectedDigest.trim().toLowerCase() !== digest
    ) {
      issues.push(`The bundle digest is ${digest}, not the expected ${options.expectedDigest}`);
    }
    if (issues.length > 0) return failed(digest);

    let updated: string;
    try {
      const catalog = JSON.parse(String(entries.get(BUNDLE_PATHS.catalog))) as unknown;
      ({ updated } = parseTier1Catalog(catalog));
    } catch (error) {
      issues.push((error as Error).message);
      return failed(digest);
    }
    const { now = new Date(), maxAgeDays = DEFAULT_MAX_AGE_DAYS } = options;
    const warnings: string[] = [];
    const checkAge = (what: string, date: string): void => {
      const days = Math.floor((now.getTime() - Date.parse(date)) / DAY_MS);
      // An unreadable date cannot show that the snapshot is fresh.
      if (days <= maxAgeDays) return;
      warnings.push(
        `${what} dated ${date} is ${days} days old (limit ${maxAgeDays}); build a fresh bundle`,
      );
    };
    checkAge('Tier-1 catalog snapshot', updated);
    if (createdAt !== undefined) checkAge('Bundle', String(createdAt));
    return { ok: true, digest, issues, warnings, entries };
  }

  /**
   * Verifies a bundle, then lints its `stellar.toml` with the network disabled.
   *
   * When the bundle holds recorded responses, account checks replay them.
   */
  async run(bytes: Uint8Array, options: VerifyBundleOptions = {}): Promise<OfflineRunResult> {
    const verification = this.verify(bytes, options);
    if (!verification.ok) return { verification, blockedAttempts: [], ok: false };
    const { entries } = verification;

    const { value: result, attempts } = await withNetworkBlocked(async () => {
      const config = entries.get(BUNDLE_PATHS.config);
      const { rules, strict, maxWarnings } =
        config === undefined
          ? { rules: {}, strict: false, maxWarnings: undefined }
          : parseConfig(BUNDLE_PATHS.config, String(config));
      const linted = lint(String(entries.get(BUNDLE_PATHS.toml)), {
        rules,
        strict,
        // Rules that use the network run in the background, where they could
        // outlive the block, so they must never start.
        checkNetwork: false,
      });
      const recorded = [...entries.keys()].some((path) => /^(?:fixtures|hars)\//.test(path));
      const network =
        recorded && linted.parsed !== undefined
          ? await checkNetworkAccounts(linted.parsed, createReplayFetch(entries))
          : [];
      const final = finalize([...linted.diagnostics, ...network], { strict }, linted.parsed);
      const tooMany = maxWarnings !== undefined && final.counts.warning > maxWarnings;
      return tooMany ? { ...final, ok: false } : final;
    });
    return {
      verification,
      result,
      blockedAttempts: attempts,
      ok: result.ok && attempts.length === 0,
    };
  }
}

/** Reads the responses of a HAR capture, keyed by method and URL. */
function parseHar(name: string, source: string | Uint8Array): Map<string, () => Response> {
  let har: unknown;
  try {
    har = JSON.parse(Buffer.from(source as string).toString('utf8'));
  } catch (error) {
    throw new Error(`HAR file ${name} is not valid JSON`, { cause: error });
  }
  const log = isRecord(har) ? har.log : undefined;
  if (!isRecord(log) || !Array.isArray(log.entries)) {
    throw new Error(`HAR file ${name} has no log.entries array`);
  }

  const responses = new Map<string, () => Response>();
  for (const entry of log.entries as unknown[]) {
    if (!isRecord(entry) || !isRecord(entry.request) || !isRecord(entry.response)) continue;
    const { method, url } = entry.request;
    const { status, content } = entry.response;
    // Browsers record an aborted request with status 0, which is not a response.
    if (typeof status !== 'number' || status < 200 || status > 599) continue;
    const { text, encoding, mimeType } = isRecord(content) ? content : {};
    const body =
      [204, 205, 304].includes(status) || typeof text !== 'string'
        ? null
        : Buffer.from(text, encoding === 'base64' ? 'base64' : 'utf8');
    const headers = { 'content-type': String(mimeType ?? 'application/json') };
    responses.set(
      `${String(method)} ${String(url)}`,
      () => new Response(body, { status, headers }),
    );
  }
  return responses;
}

/** A `fetch` that answers only from verified bundle entries. */
function createReplayFetch(entries: Map<string, Buffer>): typeof fetch {
  const recorded = new Map(
    [...entries]
      .filter(([path]) => path.startsWith('hars/'))
      .flatMap(([path, data]) => [...parseHar(path, data)]),
  );
  return async (input, init) => {
    const request = new Request(input, init);
    const respond = recorded.get(`${request.method} ${request.url}`);
    if (respond !== undefined) return respond();
    for (const candidate of fixtureCandidates(new URL(request.url))) {
      const data = entries.get(`fixtures/${candidate}`);
      if (data === undefined) continue;
      return fixtureResponse(parseFixture(String(data), candidate), request.method);
    }
    throw new Error(`The bundle holds no recorded response for ${request.url}`);
  };
}

/** Renders the integrity and freshness part of a run. */
export function renderBundleVerification(verification: BundleVerification): string {
  const lines = [`Offline bundle: ${verification.ok ? 'VERIFIED' : 'REJECTED'}`];
  if (verification.digest !== '') lines.push(`digest: sha256:${verification.digest}`);
  if (verification.ok) lines.push(`entries: ${verification.entries.size}`);
  for (const issue of verification.issues) lines.push(`error: ${issue}`);
  for (const warning of verification.warnings) lines.push(`warning: ${warning}`);
  return `${lines.map(printable).join('\n')}\n`;
}

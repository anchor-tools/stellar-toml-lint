/**
 * Reproducible build and npm tarball checksum parity verifier.
 *
 * Compares a local build directory such as `dist/` with a reference SHA-256
 * manifest or the contents of a published `.tgz` tarball. Paths and line
 * endings are normalised so Windows, Linux and macOS builds can be compared
 * deterministically. Beyond missing, extra and modified files, the scanner
 * flags non-deterministic artifacts: embedded build timestamps, absolute
 * developer paths and source maps with machine-specific source paths.
 */

import { createHash } from 'node:crypto';
import { readdir, readFile, stat } from 'node:fs/promises';
import { join, relative, sep } from 'node:path';
import { gunzipSync } from 'node:zlib';
import { errorMessage, isRecord } from '../protocols/verifierSupport.js';

export type ReproducibleFindingCode =
  | 'reproducible/missing-reference'
  | 'reproducible/invalid-manifest'
  | 'reproducible/tarball-invalid'
  | 'reproducible/local-unreadable'
  | 'reproducible/extra-file'
  | 'reproducible/missing-file'
  | 'reproducible/hash-mismatch'
  | 'reproducible/build-timestamp'
  | 'reproducible/absolute-path'
  | 'reproducible/source-map-path'
  | 'reproducible/invalid-source-map';

export type ReproducibleFindingSeverity = 'error' | 'warning' | 'info';

export interface ReproducibleFinding {
  code: ReproducibleFindingCode;
  severity: ReproducibleFindingSeverity;
  message: string;
  file?: string;
  line?: number;
  value?: string;
  expected?: string;
  actual?: string;
}

export interface ManifestFileEntry {
  path: string;
  sha256: string;
}

export interface ReferenceManifest {
  files: ManifestFileEntry[];
}

export type ReproducibleFileStatus = 'match' | 'mismatch' | 'missing' | 'extra';

export interface ReproducibleFileResult {
  path: string;
  status: ReproducibleFileStatus;
  referenceSha256?: string;
  localSha256?: string;
}

export interface ReproducibleBuildOptions {
  /** Local build directory, for example `dist`. */
  localDir: string;
  /** Parsed manifest object or manifest JSON text. */
  manifest?: unknown;
  /** Gzipped npm tarball bytes; used when `manifest` is not provided. */
  tarball?: Uint8Array;
}

export interface ReproducibleBuildReport {
  ok: boolean;
  localDir: string;
  files: ReproducibleFileResult[];
  findings: ReproducibleFinding[];
  summary: string;
}

const ISO_TIMESTAMP_PATTERN =
  /\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})\b/;
const BUILD_TIMESTAMP_MARKER_PATTERN =
  /\b(?:build[_-]?(?:time|timestamp|date)|built[_-]?at|generated[_-]?at|compiled[_-]?at|__build_(?:time|timestamp)__)\b\s*[:=]\s*["']?(?:\d{10,13}|\d{4}-\d{2}-\d{2})/i;
const ABSOLUTE_DEVELOPER_PATH_PATTERN =
  /(?:[A-Za-z]:[\\/]+(?:Users|Documents and Settings)[\\/]+[^\s"'`<>]+|\/(?:Users|home)\/[A-Za-z0-9._-]+\/[^\s"'`<>)]*|file:\/\/\/[A-Za-z]:[\\/][^\s"'`<>]+)/i;

/**
 * Normalises a manifest/tarball path to POSIX separators and rejects paths
 * that could escape the build directory. Optionally strips the npm tarball
 * `package/` root prefix.
 */
export function normalizeArtifactPath(
  rawPath: string,
  stripPackagePrefix = false,
): string | undefined {
  let value = rawPath.trim().replaceAll('\\', '/');
  while (value.startsWith('./')) value = value.slice(2);
  if (value.length === 0 || value.startsWith('/') || /^[A-Za-z]:\//.test(value)) {
    return undefined;
  }
  const segments = value.split('/').filter((segment) => segment.length > 0 && segment !== '.');
  if (segments.length === 0 || segments.some((segment) => segment === '..')) {
    return undefined;
  }
  if (stripPackagePrefix && segments[0] === 'package') segments.shift();
  const normalized = segments.join('/');
  return normalized.length === 0 ? undefined : normalized;
}

/** Converts CRLF and lone CR line endings to LF. */
export function normalizeLineEndings(content: Uint8Array): Uint8Array {
  const output: number[] = [];
  for (let index = 0; index < content.length; index++) {
    const byte = content[index] as number;
    if (byte === 0x0d) {
      output.push(0x0a);
      if (index + 1 < content.length && content[index + 1] === 0x0a) index++;
    } else {
      output.push(byte);
    }
  }
  return Uint8Array.from(output);
}

function isBinaryContent(content: Uint8Array): boolean {
  return content.includes(0);
}

/**
 * Deterministic SHA-256 digest of artifact content. Text files have line
 * endings normalised to LF; binary files containing NUL bytes are hashed
 * byte-for-byte.
 */
export function digestArtifactContent(content: Uint8Array): string {
  const normalized = isBinaryContent(content) ? content : normalizeLineEndings(content);
  return createHash('sha256').update(normalized).digest('hex');
}

function normalizeSha256(value: unknown): string | undefined {
  if (typeof value !== 'string') return undefined;
  const digest = value.trim().toLowerCase();
  return /^[a-f0-9]{64}$/.test(digest) ? digest : undefined;
}

/** Parses an array-style or map-style reference hash manifest. */
export function parseReferenceManifest(input: unknown): ReferenceManifest {
  let value = input;
  if (typeof value === 'string') {
    try {
      value = JSON.parse(value) as unknown;
    } catch {
      throw new Error('Reference manifest is not valid JSON.');
    }
  }
  if (!isRecord(value)) {
    throw new Error('Reference manifest must be a JSON object with a "files" property.');
  }
  const filesField = value['files'];
  const entries = new Map<string, string>();
  const add = (rawPath: unknown, rawSha: unknown): void => {
    if (typeof rawPath !== 'string') {
      throw new Error('Reference manifest entry path must be a string.');
    }
    const path = normalizeArtifactPath(rawPath, true);
    if (path === undefined) {
      throw new Error(`Reference manifest entry has an invalid path "${rawPath}".`);
    }
    if (entries.has(path)) {
      throw new Error(`Reference manifest contains a duplicate path "${path}".`);
    }
    const sha256 = normalizeSha256(rawSha);
    if (sha256 === undefined) {
      throw new Error(`Reference manifest entry "${path}" has an invalid SHA-256 digest.`);
    }
    entries.set(path, sha256);
  };

  if (Array.isArray(filesField)) {
    for (const entry of filesField) {
      if (!isRecord(entry)) {
        throw new Error('Reference manifest file entries must be objects.');
      }
      add(entry['path'], entry['sha256']);
    }
  } else if (isRecord(filesField)) {
    for (const [rawPath, rawValue] of Object.entries(filesField)) {
      const sha = isRecord(rawValue) ? rawValue['sha256'] : rawValue;
      add(rawPath, sha);
    }
  } else {
    throw new Error(
      'Reference manifest "files" must be an array or an object mapping paths to SHA-256 digests.',
    );
  }

  const files = [...entries.entries()]
    .map(([path, sha256]) => ({ path, sha256 }))
    .sort((left, right) => (left.path < right.path ? -1 : 1));
  return { files };
}

function readTarString(header: Uint8Array, start: number, length: number): string {
  return Buffer.from(header.subarray(start, start + length))
    .toString('utf8')
    .replace(/\0.*$/s, '')
    .trim();
}

/**
 * Unpacks the regular file entries of a gzipped USTAR tarball (such as
 * `npm pack` output) into a reference manifest, stripping `package/`.
 */
export function manifestFromTarball(tarball: Uint8Array): ReferenceManifest {
  let buffer: Uint8Array;
  try {
    buffer = new Uint8Array(gunzipSync(tarball));
  } catch (error) {
    throw new Error(`Tarball is not valid gzip data: ${errorMessage(error)}`, { cause: error });
  }
  const entries = new Map<string, string>();
  let offset = 0;
  while (offset + 512 <= buffer.length) {
    const header = buffer.subarray(offset, offset + 512);
    if (header.every((byte) => byte === 0)) break;
    const name = readTarString(header, 0, 100);
    const prefix = readTarString(header, 345, 155);
    const size = Number.parseInt(readTarString(header, 124, 12), 8) || 0;
    const typeFlag = String.fromCharCode(header[156] as number);
    const fullName = prefix.length > 0 ? `${prefix}/${name}` : name;
    const dataStart = offset + 512;
    const dataEnd = dataStart + size;
    if (dataEnd > buffer.length) {
      throw new Error(`Tarball entry "${fullName}" is truncated.`);
    }
    if (typeFlag === '0' || typeFlag === '\0') {
      const path = normalizeArtifactPath(fullName, true);
      if (path === undefined) {
        throw new Error(`Tarball entry has an invalid path "${fullName}".`);
      }
      entries.set(path, digestArtifactContent(buffer.subarray(dataStart, dataEnd)));
    }
    offset = dataStart + Math.ceil(size / 512) * 512;
  }
  const files = [...entries.entries()]
    .map(([path, sha256]) => ({ path, sha256 }))
    .sort((left, right) => (left.path < right.path ? -1 : 1));
  return { files };
}

function isVolatileSourceMapPath(value: string): boolean {
  return (
    value.startsWith('/') ||
    value.includes('\\') ||
    /^[A-Za-z]:/.test(value) ||
    /^file:\/\//i.test(value) ||
    /(?:^|\/)(?:Users|home)\/[^/]+\//.test(value)
  );
}

function scanSourceMap(filePath: string, text: string, findings: ReproducibleFinding[]): void {
  let parsed: unknown;
  try {
    parsed = JSON.parse(text) as unknown;
  } catch (error) {
    findings.push({
      code: 'reproducible/invalid-source-map',
      severity: 'error',
      message: `Source map "${filePath}" is not valid JSON: ${errorMessage(error)}`,
      file: filePath,
    });
    return;
  }
  if (!isRecord(parsed)) {
    findings.push({
      code: 'reproducible/invalid-source-map',
      severity: 'error',
      message: `Source map "${filePath}" must contain a JSON object.`,
      file: filePath,
    });
    return;
  }
  const sourceRoot = parsed['sourceRoot'];
  if (typeof sourceRoot === 'string' && isVolatileSourceMapPath(sourceRoot)) {
    findings.push({
      code: 'reproducible/source-map-path',
      severity: 'error',
      message: `Volatile sourceRoot "${sourceRoot}" in source map "${filePath}".`,
      file: filePath,
      value: sourceRoot,
    });
  }
  const sources = parsed['sources'];
  if (!Array.isArray(sources)) return;
  for (const source of sources) {
    if (typeof source !== 'string') continue;
    if (!isVolatileSourceMapPath(source)) continue;
    findings.push({
      code: 'reproducible/source-map-path',
      severity: 'error',
      message: `Volatile source path "${source}" in source map "${filePath}".`,
      file: filePath,
      value: source,
    });
  }
}

function scanArtifactDeterminism(
  filePath: string,
  content: Uint8Array,
  findings: ReproducibleFinding[],
): void {
  if (isBinaryContent(content)) return;
  const text = Buffer.from(content).toString('utf8');
  const lines = text.split(/\r\n|\r|\n/);
  for (let index = 0; index < lines.length; index++) {
    const line = lines[index] as string;
    const timestampMatch =
      ISO_TIMESTAMP_PATTERN.exec(line) ?? BUILD_TIMESTAMP_MARKER_PATTERN.exec(line);
    if (timestampMatch !== null) {
      findings.push({
        code: 'reproducible/build-timestamp',
        severity: 'error',
        message: `Embedded build timestamp "${timestampMatch[0]}" in "${filePath}" at line ${index + 1}.`,
        file: filePath,
        line: index + 1,
        value: timestampMatch[0],
      });
    }
    const pathMatch = ABSOLUTE_DEVELOPER_PATH_PATTERN.exec(line);
    if (pathMatch !== null) {
      findings.push({
        code: 'reproducible/absolute-path',
        severity: 'error',
        message: `Absolute developer path "${pathMatch[0]}" in "${filePath}" at line ${index + 1}.`,
        file: filePath,
        line: index + 1,
        value: pathMatch[0],
      });
    }
  }
  if (filePath.toLowerCase().endsWith('.map')) scanSourceMap(filePath, text, findings);
}

interface LocalArtifact {
  content: Uint8Array;
  sha256: string;
}

async function walkLocalBuild(root: string): Promise<Map<string, LocalArtifact>> {
  const names = await readdir(root, { recursive: true, encoding: 'utf8' });
  names.sort();
  const files = new Map<string, LocalArtifact>();
  for (const name of names) {
    const fullPath = join(root, name);
    const stats = await stat(fullPath);
    if (!stats.isFile()) continue;
    const relativePath = relative(root, fullPath).split(sep).join('/');
    const content = new Uint8Array(await readFile(fullPath));
    files.set(relativePath, { content, sha256: digestArtifactContent(content) });
  }
  return files;
}

export class ReproducibleBuildVerifier {
  constructor(private readonly options: ReproducibleBuildOptions) {}

  async verify(): Promise<ReproducibleBuildReport> {
    const findings: ReproducibleFinding[] = [];
    let reference: ReferenceManifest | undefined;

    if (this.options.tarball !== undefined) {
      try {
        reference = manifestFromTarball(this.options.tarball);
      } catch (error) {
        findings.push({
          code: 'reproducible/tarball-invalid',
          severity: 'error',
          message: errorMessage(error),
        });
      }
    } else if (this.options.manifest !== undefined) {
      try {
        reference = parseReferenceManifest(this.options.manifest);
      } catch (error) {
        findings.push({
          code: 'reproducible/invalid-manifest',
          severity: 'error',
          message: errorMessage(error),
        });
      }
    } else {
      findings.push({
        code: 'reproducible/missing-reference',
        severity: 'error',
        message: 'Provide a reference SHA-256 manifest or a .tgz tarball buffer.',
      });
    }

    let local: Map<string, LocalArtifact>;
    try {
      local = await walkLocalBuild(this.options.localDir);
    } catch (error) {
      findings.push({
        code: 'reproducible/local-unreadable',
        severity: 'error',
        message: `Could not read local build directory "${this.options.localDir}": ${errorMessage(error)}`,
      });
      local = new Map();
    }

    for (const [filePath, artifact] of local) {
      scanArtifactDeterminism(filePath, artifact.content, findings);
    }

    const files: ReproducibleFileResult[] = [];
    if (reference !== undefined) {
      const expected = new Map(reference.files.map((entry) => [entry.path, entry.sha256]));
      for (const [filePath, artifact] of local) {
        const expectedSha = expected.get(filePath);
        if (expectedSha === undefined) {
          files.push({ path: filePath, status: 'extra', localSha256: artifact.sha256 });
          findings.push({
            code: 'reproducible/extra-file',
            severity: 'error',
            message:
              `Unexpected file "${filePath}" (SHA-256 ${artifact.sha256}) is present in the ` +
              'local build but missing from the reference manifest.',
            file: filePath,
            actual: artifact.sha256,
          });
        } else if (expectedSha === artifact.sha256) {
          files.push({
            path: filePath,
            status: 'match',
            referenceSha256: expectedSha,
            localSha256: artifact.sha256,
          });
        } else {
          files.push({
            path: filePath,
            status: 'mismatch',
            referenceSha256: expectedSha,
            localSha256: artifact.sha256,
          });
          findings.push({
            code: 'reproducible/hash-mismatch',
            severity: 'error',
            message:
              `SHA-256 mismatch for "${filePath}": expected ${expectedSha} ` +
              `but local build produced ${artifact.sha256}.`,
            file: filePath,
            expected: expectedSha,
            actual: artifact.sha256,
          });
        }
      }
      for (const entry of reference.files) {
        if (local.has(entry.path)) continue;
        files.push({
          path: entry.path,
          status: 'missing',
          referenceSha256: entry.sha256,
        });
        findings.push({
          code: 'reproducible/missing-file',
          severity: 'error',
          message:
            `Expected file "${entry.path}" (SHA-256 ${entry.sha256}) is missing from the ` +
            'local build.',
          file: entry.path,
          expected: entry.sha256,
        });
      }
      files.sort((left, right) => (left.path < right.path ? -1 : 1));
    }

    const ok = !findings.some((finding) => finding.severity === 'error');
    const matched = files.filter((file) => file.status === 'match').length;
    const summary = ok
      ? `Reproducible build verified: ${matched} file(s) match the reference manifest.`
      : `${findings.length} reproducibility finding(s) detected across ${files.length} file(s).`;
    return {
      ok,
      localDir: this.options.localDir,
      files,
      findings,
      summary,
    };
  }
}

export async function verifyReproducibleBuild(
  options: ReproducibleBuildOptions,
): Promise<ReproducibleBuildReport> {
  return new ReproducibleBuildVerifier(options).verify();
}

/** Human-readable rendering for the `verify-reproducible` CLI command. */
export function renderReproducibleReport(report: ReproducibleBuildReport): string {
  const lines: string[] = [];
  lines.push(`Reproducible build verification — ${report.localDir}`);
  lines.push(`Files compared: ${report.files.length}`);
  for (const file of report.files) {
    if (file.status === 'match') {
      lines.push(`  [match] ${file.path} sha256=${file.localSha256}`);
    } else if (file.status === 'mismatch') {
      lines.push(
        `  [mismatch] ${file.path} expected=${file.referenceSha256} ` +
          `actual=${file.localSha256}`,
      );
    } else if (file.status === 'extra') {
      lines.push(`  [extra] ${file.path} actual=${file.localSha256}`);
    } else {
      lines.push(`  [missing] ${file.path} expected=${file.referenceSha256}`);
    }
  }
  if (report.findings.length === 0) {
    lines.push('No reproducibility issues found.');
  } else {
    lines.push(`Findings (${report.findings.length}):`);
    for (const finding of report.findings) {
      const location =
        finding.file === undefined
          ? ''
          : ` (${finding.file}${finding.line !== undefined ? `:${finding.line}` : ''})`;
      lines.push(`  [${finding.severity}] ${finding.code}${location}: ${finding.message}`);
    }
  }
  lines.push(`Result: ${report.ok ? 'pass' : 'fail'}`);
  return `${lines.join('\n')}\n`;
}

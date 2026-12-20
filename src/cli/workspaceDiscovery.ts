/**
 * Monorepo workspace auto-discovery engine.
 *
 * Detects workspace roots and member package globs from `pnpm-workspace.yaml`,
 * `package.json` (`workspaces`), and `Cargo.toml` (`[workspace].members`),
 * expands the globs with `.gitignore` and negation (`!excluded/**`) support,
 * and discovers each package's `stellar.toml` / `*.stellar.toml` files.
 *
 * Per-package configs inherit the root `.stellartomlrc.json` and override its
 * `rules` map. Directory walks resolve symlinks with `realpath`, so symlink
 * cycles are reported and never recursed into.
 */

import { readFile, readdir, realpath, stat } from 'node:fs/promises';
import type { Dirent } from 'node:fs';
import { basename, dirname, join, relative, resolve } from 'node:path';
import { parse as parseToml } from 'smol-toml';

/** Filenames recognized as lintable Stellar Info Files. */
export const TOML_FILE_PATTERNS: readonly string[] = ['stellar.toml', '*.stellar.toml'];

/** Manifest filenames that define a workspace. */
const MANIFEST_FILES = {
  pnpm: 'pnpm-workspace.yaml',
  npm: 'package.json',
  cargo: 'Cargo.toml',
} as const;

/** Project config filename used for hierarchical inheritance. */
const CONFIG_FILENAME = '.stellartomlrc.json';

/** Supported workspace manifest types. */
export type WorkspaceManifestType = 'pnpm' | 'npm' | 'cargo' | 'none';

/** A discovered workspace package. */
export interface WorkspacePackage {
  /** Package name from package.json/Cargo.toml, or the directory basename. */
  name: string;
  /** Absolute path to the package directory. */
  path: string;
  /** Absolute path to the workspace root. */
  root: string;
  /** POSIX relative path from the workspace root to the package. */
  relativePath: string;
  /** Merged root + package-local config. */
  config?: Record<string, unknown>;
  /** Absolute paths of the TOML files discovered in this package. */
  tomlFiles: string[];
}

/** Result of workspace discovery. */
export interface WorkspaceDiscoveryResult {
  /** The detected workspace root directory. */
  root: string;
  /** The manifest that defined the workspace. */
  manifestType: WorkspaceManifestType;
  /** Raw workspace member globs from the manifest. */
  memberGlobs: string[];
  /** Selected workspace packages. */
  packages: WorkspacePackage[];
  /** Absolute paths of every selected TOML file, including root files. */
  allTomlFiles: string[];
  /** Symlink cycles seen while walking the workspace. */
  symlinkCycles: string[];
}

/** Options for workspace discovery. */
export interface WorkspaceDiscoveryOptions {
  /** Starting directory (default: process.cwd()). */
  root?: string;
  /** Filter to matching package names or relative paths. */
  filter?: string;
  /** Respect `.gitignore` while walking (default: true). */
  respectGitignore?: boolean;
  /** Maximum directory traversal depth (default: 100). */
  maxDepth?: number;
}

/** Options for the symlink-safe file walker. */
export interface WorkspaceWalkOptions {
  maxDepth?: number;
  ignorePatterns?: readonly string[];
  rootForIgnore?: string;
}

/** Result of the symlink-safe file walker. */
export interface WorkspaceWalkResult {
  files: string[];
  cycles: string[];
}

interface IgnoreRule {
  negated: boolean;
  dirOnly: boolean;
  regex: RegExp;
}

interface TreeWalkOptions {
  maxDepth: number;
  ignoreRules: readonly IgnoreRule[];
  rootForIgnore: string;
  includeFile?: (name: string) => boolean;
}

interface TreeWalkResult {
  files: string[];
  directories: string[];
  cycles: string[];
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function stringArray(value: unknown): string[] {
  if (!Array.isArray(value)) return [];
  return value.filter((item): item is string => typeof item === 'string' && item.trim() !== '');
}

function toRel(root: string, target: string): string {
  return relative(root, target).replace(/\\/g, '/');
}

function normalizePattern(pattern: string): string {
  let normalized = pattern.trim().replace(/\\/g, '/');
  while (normalized.startsWith('./')) normalized = normalized.slice(2);
  if (normalized.startsWith('/')) normalized = normalized.slice(1);
  if (normalized.endsWith('/')) normalized = normalized.slice(0, -1);
  return normalized;
}

function globSource(pattern: string): string {
  const normalized = normalizePattern(pattern);
  if (normalized.endsWith('/**')) {
    return `${globSource(normalized.slice(0, -3))}(?:/.*)?`;
  }

  let source = '';
  for (let i = 0; i < normalized.length; i++) {
    const char = normalized[i] as string;
    if (char === '*') {
      if (normalized[i + 1] === '*') {
        while (normalized[i + 1] === '*') i++;
        if (normalized[i + 1] === '/') {
          source += '(?:.*/)?';
          i++;
        } else {
          source += '.*';
        }
      } else {
        source += '[^/]*';
      }
    } else if (char === '?') {
      source += '[^/]';
    } else {
      source += char.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    }
  }
  return source;
}

function globToRegExp(pattern: string): RegExp {
  return new RegExp(`^${globSource(pattern)}$`);
}

function compileIgnoreRules(patterns: readonly string[]): IgnoreRule[] {
  const rules: IgnoreRule[] = [];
  for (const raw of patterns) {
    let pattern = raw.trim();
    if (pattern === '') continue;

    let negated = false;
    if (pattern.startsWith('!')) {
      negated = true;
      pattern = pattern.slice(1);
    }

    let dirOnly = false;
    if (pattern.endsWith('/')) {
      dirOnly = true;
      pattern = pattern.slice(0, -1);
    }

    const anchored = pattern.startsWith('/') || pattern.includes('/');
    const cleaned = normalizePattern(pattern);
    if (cleaned === '') continue;

    const prefix = anchored ? '^' : '(?:^|.*/)';
    rules.push({
      negated,
      dirOnly,
      regex: new RegExp(`${prefix}${globSource(cleaned)}(?:$|/)`),
    });
  }
  return rules;
}

function isIgnoredPath(
  relPath: string,
  isDirectory: boolean,
  rules: readonly IgnoreRule[],
): boolean {
  let ignored = false;
  for (const rule of rules) {
    if (rule.dirOnly && !isDirectory) continue;
    if (rule.regex.test(relPath)) ignored = !rule.negated;
  }
  return ignored;
}

function parseYamlScalar(raw: string): string {
  let value = raw.trim();
  if (value === '' || value.startsWith('#')) return '';
  const quote = value[0];
  if (quote === "'" || quote === '"') {
    const end = value.indexOf(quote, 1);
    value = end === -1 ? value.slice(1) : value.slice(1, end);
    return value;
  }
  const comment = value.search(/\s#/);
  if (comment !== -1) value = value.slice(0, comment);
  return value.trim();
}

/** Parse pnpm-workspace.yaml and return its `packages` globs. */
export async function parsePnpmWorkspace(root: string): Promise<string[]> {
  try {
    const content = await readFile(join(root, MANIFEST_FILES.pnpm), 'utf8');
    const globs: string[] = [];
    let inPackages = false;

    for (const rawLine of content.split(/\r?\n/)) {
      const trimmed = rawLine.trim();
      if (trimmed === '' || trimmed.startsWith('#')) continue;

      const topLevel = /^([A-Za-z0-9_-]+)\s*:\s*(.*)$/.exec(rawLine);
      if (topLevel !== null) {
        inPackages = topLevel[1] === 'packages';
        const rawValue = parseYamlScalar(topLevel[2] as string);
        if (inPackages && rawValue !== '') {
          const inline = /^\[(.*)\]$/.exec(rawValue);
          if (inline !== null) {
            for (const item of (inline[1] as string).split(',')) {
              const scalar = parseYamlScalar(item);
              if (scalar !== '') globs.push(scalar);
            }
          } else if (!rawValue.startsWith('[')) {
            globs.push(rawValue);
          }
        }
        continue;
      }

      if (!inPackages) continue;
      const item = /^\s*-\s*(.*)$/.exec(rawLine);
      if (item !== null) {
        const scalar = parseYamlScalar(item[1] as string);
        if (scalar !== '') globs.push(scalar);
      }
    }

    return globs;
  } catch {
    return [];
  }
}

/** Parse package.json `workspaces` (array or `{ packages: [...] }`). */
export async function parsePackageJsonWorkspaces(root: string): Promise<string[]> {
  try {
    const parsed: unknown = JSON.parse(await readFile(join(root, MANIFEST_FILES.npm), 'utf8'));
    if (!isRecord(parsed)) return [];
    const workspaces = parsed.workspaces;
    if (Array.isArray(workspaces)) return stringArray(workspaces);
    if (isRecord(workspaces)) return stringArray(workspaces.packages);
    return [];
  } catch {
    return [];
  }
}

/** Parse Cargo.toml `[workspace].members`. */
export async function parseCargoWorkspace(root: string): Promise<string[]> {
  try {
    const parsed = parseToml(await readFile(join(root, MANIFEST_FILES.cargo), 'utf8')) as Record<
      string,
      unknown
    >;
    const workspace = parsed.workspace;
    if (!isRecord(workspace)) return [];
    return stringArray(workspace.members);
  } catch {
    return [];
  }
}

async function fileExists(path: string): Promise<boolean> {
  try {
    await readFile(path, 'utf8');
    return true;
  } catch {
    return false;
  }
}

/**
 * Detect the workspace manifest type in one directory.
 *
 * Precedence matches pnpm-first tooling: pnpm-workspace.yaml, then npm
 * package.json workspaces, then Cargo.toml `[workspace]`.
 */
export async function detectWorkspaceManifest(dir: string): Promise<WorkspaceManifestType> {
  if (await fileExists(join(dir, MANIFEST_FILES.pnpm))) return 'pnpm';
  if ((await parsePackageJsonWorkspaces(dir)).length > 0) return 'npm';
  if ((await parseCargoWorkspace(dir)).length > 0) return 'cargo';
  return 'none';
}

/** Walk upward from `startDir` until a workspace manifest is found. */
export async function findWorkspaceRoot(
  startDir: string,
): Promise<{ root: string; manifestType: WorkspaceManifestType }> {
  const start = resolve(startDir);
  let dir = start;
  for (;;) {
    const manifestType = await detectWorkspaceManifest(dir);
    if (manifestType !== 'none') return { root: dir, manifestType };
    const parent = dirname(dir);
    if (parent === dir) return { root: start, manifestType: 'none' };
    dir = parent;
  }
}

/** Detect a manifest in `dir` and return its type plus raw globs. */
export async function getWorkspaceMemberGlobs(
  dir: string,
): Promise<{ type: WorkspaceManifestType; globs: string[] }> {
  const type = await detectWorkspaceManifest(dir);
  let globs: string[] = [];
  if (type === 'pnpm') globs = await parsePnpmWorkspace(dir);
  else if (type === 'npm') globs = await parsePackageJsonWorkspaces(dir);
  else if (type === 'cargo') globs = await parseCargoWorkspace(dir);
  return { type, globs };
}

/** Read the workspace root's `.gitignore` patterns, ignoring comments/blanks. */
export async function loadGitignorePatterns(root: string): Promise<string[]> {
  try {
    const content = await readFile(join(root, '.gitignore'), 'utf8');
    return content
      .split(/\r?\n/)
      .map((line) => line.trim())
      .filter((line) => line !== '' && !line.startsWith('#'));
  } catch {
    return [];
  }
}

async function walkTree(startDir: string, options: TreeWalkOptions): Promise<TreeWalkResult> {
  const files: string[] = [];
  const directories: string[] = [];
  const cycles: string[] = [];
  const active = new Set<string>();
  const visited = new Set<string>();

  async function walk(dir: string, depth: number): Promise<void> {
    let real: string;
    try {
      real = await realpath(dir);
    } catch {
      return;
    }
    if (active.has(real)) {
      cycles.push(dir);
      return;
    }
    if (visited.has(real)) return;

    active.add(real);
    visited.add(real);

    let entries: Dirent[];
    try {
      entries = await readdir(dir, { withFileTypes: true });
    } catch {
      active.delete(real);
      return;
    }

    for (const entry of entries) {
      const name = String(entry.name);
      if (name.startsWith('.') || name === 'node_modules') continue;
      const full = join(dir, name);

      let isDirectory = entry.isDirectory();
      if (entry.isSymbolicLink()) {
        try {
          isDirectory = (await stat(full)).isDirectory();
        } catch {
          continue;
        }
      }

      const rel = toRel(options.rootForIgnore, full);
      if (isIgnoredPath(rel, isDirectory, options.ignoreRules)) continue;

      if (isDirectory) {
        directories.push(full);
        if (depth < options.maxDepth) await walk(full, depth + 1);
      } else if (options.includeFile?.(name) === true) {
        files.push(full);
      }
    }

    active.delete(real);
  }

  await walk(startDir, 0);
  return { files: files.sort(), directories: directories.sort(), cycles };
}

async function expandWorkspaceGlobsDetailed(
  root: string,
  globs: readonly string[],
  options: { respectGitignore?: boolean; maxDepth?: number } = {},
): Promise<{ directories: string[]; cycles: string[] }> {
  const included: string[] = [];
  const excluded: string[] = [];
  for (const raw of globs) {
    const pattern = raw.trim();
    if (pattern === '') continue;
    if (pattern.startsWith('!')) excluded.push(pattern.slice(1));
    else included.push(pattern);
  }
  if (included.length === 0) return { directories: [], cycles: [] };

  const ignoreRules =
    options.respectGitignore === false ? [] : compileIgnoreRules(await loadGitignorePatterns(root));
  const maxDepth = options.maxDepth ?? 100;
  const { directories, cycles } = await walkTree(root, {
    maxDepth,
    ignoreRules,
    rootForIgnore: root,
  });

  const includedMatchers = included.map(globToRegExp);
  const excludedMatchers = excluded.map(globToRegExp);
  const selected = directories.filter((dir) => {
    const rel = toRel(root, dir);
    if (!includedMatchers.some((matcher) => matcher.test(rel))) return false;
    return !excludedMatchers.some((matcher) => matcher.test(rel));
  });

  return { directories: [...new Set(selected)].sort(), cycles };
}

/** Expand workspace member globs to matching package directories. */
export async function expandWorkspaceGlobs(
  root: string,
  globs: readonly string[],
  options: { respectGitignore?: boolean; maxDepth?: number } = {},
): Promise<string[]> {
  return (await expandWorkspaceGlobsDetailed(root, globs, options)).directories;
}

/** Walk a directory tree, reporting symlink cycles instead of recursing forever. */
export async function walkWithSymlinkProtection(
  dir: string,
  filePatterns: readonly string[] = TOML_FILE_PATTERNS,
  options: WorkspaceWalkOptions = {},
): Promise<WorkspaceWalkResult> {
  const matchers = filePatterns.map(globToRegExp);
  const includeFile = (name: string): boolean => matchers.some((matcher) => matcher.test(name));
  const ignoreRules = compileIgnoreRules(options.ignorePatterns ?? []);
  const maxDepth = options.maxDepth ?? 100;
  const rootForIgnore = options.rootForIgnore ?? dir;

  const result = await walkTree(dir, { maxDepth, ignoreRules, rootForIgnore, includeFile });
  return { files: result.files, cycles: [...new Set(result.cycles)] };
}

/** Merge root and package-local configs, with package `rules` overriding root rules. */
export async function mergeConfig(
  rootConfig: Record<string, unknown> | null,
  packageConfig: Record<string, unknown> | null,
): Promise<Record<string, unknown>> {
  const result: Record<string, unknown> = {};
  const rules: Record<string, unknown> = {};
  let hasRules = false;

  const apply = (config: Record<string, unknown> | null): void => {
    if (config === null) return;
    for (const [key, value] of Object.entries(config)) {
      if (key === 'rules' && isRecord(value)) {
        hasRules = true;
        Object.assign(rules, value);
      } else {
        result[key] = value;
      }
    }
  };

  apply(rootConfig);
  apply(packageConfig);
  if (hasRules) result.rules = rules;
  return result;
}

/** Read one directory's `.stellartomlrc.json`; returns null when missing/invalid. */
export async function loadConfigFromDir(dir: string): Promise<Record<string, unknown> | null> {
  try {
    const parsed: unknown = JSON.parse(await readFile(join(dir, CONFIG_FILENAME), 'utf8'));
    return isRecord(parsed) ? parsed : null;
  } catch {
    return null;
  }
}

async function readPackageName(dir: string): Promise<string> {
  try {
    const parsed: unknown = JSON.parse(await readFile(join(dir, MANIFEST_FILES.npm), 'utf8'));
    if (isRecord(parsed) && typeof parsed.name === 'string' && parsed.name.trim() !== '') {
      return parsed.name;
    }
  } catch {
    // Fall through to Cargo.toml / directory name.
  }

  try {
    const parsed = parseToml(await readFile(join(dir, MANIFEST_FILES.cargo), 'utf8')) as Record<
      string,
      unknown
    >;
    const pkg = parsed.package;
    if (isRecord(pkg) && typeof pkg.name === 'string' && pkg.name.trim() !== '') {
      return pkg.name;
    }
  } catch {
    // Fall through to the directory name.
  }

  return basename(dir);
}

/** Discover workspace packages and their TOML files. */
export async function discoverWorkspaces(
  options: WorkspaceDiscoveryOptions = {},
): Promise<WorkspaceDiscoveryResult> {
  const start = resolve(options.root ?? process.cwd());
  const found = await findWorkspaceRoot(start);
  const root = found.root;
  const { type: manifestType, globs } = await getWorkspaceMemberGlobs(root);

  const expanded = await expandWorkspaceGlobsDetailed(root, globs, {
    ...(options.respectGitignore === undefined
      ? {}
      : { respectGitignore: options.respectGitignore }),
  });
  const cycles = [...expanded.cycles];
  const ignorePatterns =
    options.respectGitignore === false ? [] : await loadGitignorePatterns(root);
  const rootConfig = await loadConfigFromDir(root);
  const maxDepth = options.maxDepth ?? 100;

  const packages: WorkspacePackage[] = [];
  for (const memberDir of expanded.directories) {
    const packageConfig = await loadConfigFromDir(memberDir);
    const config = await mergeConfig(rootConfig, packageConfig);
    const name = await readPackageName(memberDir);
    const walked = await walkWithSymlinkProtection(memberDir, TOML_FILE_PATTERNS, {
      maxDepth,
      rootForIgnore: root,
      ignorePatterns,
    });
    cycles.push(...walked.cycles);
    packages.push({
      name,
      path: memberDir,
      root,
      relativePath: toRel(root, memberDir),
      config,
      tomlFiles: walked.files,
    });
  }

  const rootWalk = await walkWithSymlinkProtection(root, TOML_FILE_PATTERNS, {
    maxDepth: 0,
    rootForIgnore: root,
    ignorePatterns,
  });
  cycles.push(...rootWalk.cycles);

  const selected =
    options.filter === undefined ? packages : filterWorkspaces(packages, options.filter);
  const allTomlFiles = selected.flatMap((pkg) => pkg.tomlFiles);
  if (options.filter === undefined) allTomlFiles.push(...rootWalk.files);

  return {
    root,
    manifestType,
    memberGlobs: globs,
    packages: selected,
    allTomlFiles: [...new Set(allTomlFiles)].sort(),
    symlinkCycles: [...new Set(cycles)].sort(),
  };
}

/** Filter packages by exact name first, then name or relative-path substring. */
export function filterWorkspaces(packages: WorkspacePackage[], filter: string): WorkspacePackage[] {
  const needle = filter.trim();
  if (needle === '') return packages;
  const exact = packages.filter((pkg) => pkg.name === needle);
  if (exact.length > 0) return exact;
  return packages.filter((pkg) => pkg.name.includes(needle) || pkg.relativePath.includes(needle));
}

/** Format the per-package discovery summary table. */
export function formatWorkspaceSummaryTable(result: WorkspaceDiscoveryResult): string {
  const lines: string[] = [];
  lines.push(`Workspace Summary (${result.manifestType})`);
  lines.push(`Root: ${result.root}`);
  lines.push('-'.repeat(72));
  lines.push(`${'Package'.padEnd(28)}${'Path'.padEnd(28)}${'TOML files'.padEnd(12)}Config`);

  for (const pkg of result.packages) {
    const config = pkg.config !== undefined && Object.keys(pkg.config).length > 0 ? 'yes' : 'no';
    lines.push(
      `${pkg.name.padEnd(28)}${pkg.relativePath.padEnd(28)}${String(pkg.tomlFiles.length).padEnd(12)}${config}`,
    );
  }

  lines.push('-'.repeat(72));
  const packageCount = result.packages.length;
  const fileCount = result.allTomlFiles.length;
  lines.push(
    `Total: ${packageCount} package${packageCount === 1 ? '' : 's'}, ${fileCount} toml file${fileCount === 1 ? '' : 's'}`,
  );
  if (result.symlinkCycles.length > 0) {
    lines.push(`Warning: ${result.symlinkCycles.length} symlink cycle(s) detected`);
  }
  return lines.join('\n');
}

/**
 * Object-oriented facade over the discovery helpers.
 *
 * The CLI constructs it with `{ root }` or calls `discover(root)`; all methods
 * are exposed for embedders that need just one stage of discovery.
 */
export class MonorepoWorkspaceDiscovery {
  private readonly defaults: WorkspaceDiscoveryOptions;

  constructor(options: WorkspaceDiscoveryOptions | string = {}) {
    this.defaults = typeof options === 'string' ? { root: options } : options;
  }

  discover(options: WorkspaceDiscoveryOptions | string = {}): Promise<WorkspaceDiscoveryResult> {
    const override = typeof options === 'string' ? { root: options } : options;
    return discoverWorkspaces({ ...this.defaults, ...override });
  }

  parsePnpmWorkspace(root: string): Promise<string[]> {
    return parsePnpmWorkspace(root);
  }

  parsePackageJsonWorkspaces(root: string): Promise<string[]> {
    return parsePackageJsonWorkspaces(root);
  }

  parseCargoWorkspace(root: string): Promise<string[]> {
    return parseCargoWorkspace(root);
  }

  detectWorkspaceManifest(dir: string): Promise<WorkspaceManifestType> {
    return detectWorkspaceManifest(dir);
  }

  findWorkspaceRoot(
    startDir: string,
  ): Promise<{ root: string; manifestType: WorkspaceManifestType }> {
    return findWorkspaceRoot(startDir);
  }

  getWorkspaceMemberGlobs(dir: string): Promise<{ type: WorkspaceManifestType; globs: string[] }> {
    return getWorkspaceMemberGlobs(dir);
  }

  expandWorkspaceGlobs(root: string, globs: readonly string[]): Promise<string[]> {
    return expandWorkspaceGlobs(root, globs, this.defaults);
  }

  walkWithSymlinkProtection(
    dir: string,
    filePatterns?: readonly string[],
    options?: WorkspaceWalkOptions,
  ): Promise<WorkspaceWalkResult> {
    return walkWithSymlinkProtection(dir, filePatterns, options);
  }

  mergeConfig(
    rootConfig: Record<string, unknown> | null,
    packageConfig: Record<string, unknown> | null,
  ): Promise<Record<string, unknown>> {
    return mergeConfig(rootConfig, packageConfig);
  }

  loadConfigFromDir(dir: string): Promise<Record<string, unknown> | null> {
    return loadConfigFromDir(dir);
  }

  filterWorkspaces(packages: WorkspacePackage[], filter: string): WorkspacePackage[] {
    return filterWorkspaces(packages, filter);
  }

  formatSummary(result: WorkspaceDiscoveryResult): string {
    return formatWorkspaceSummaryTable(result);
  }
}

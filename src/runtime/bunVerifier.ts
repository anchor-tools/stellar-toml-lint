/**
 * Bun runtime compatibility, checked from Node.
 *
 * Bun runs the published package through `bunx stellar-toml-lint` and can
 * compile the CLI into a single executable with `bun build --compile`. Bun
 * implements most Node built-ins, but not all of every one: a `node:tls` or
 * `node:crypto` API it lacks fails only at the moment it is called, so a
 * Bun user can hit it long after installation. This module makes those gaps
 * visible ahead of time:
 *
 * - {@link BunCompatibilityVerifier} audits `package.json` exports and every
 *   built-in import against {@link BUN_NODE_COMPAT}, a snapshot of Bun's
 *   published Node compatibility matrix, and flags calls into APIs Bun is known
 *   to be missing.
 * - {@link planBunCompile}, {@link detectBun} and {@link benchmarkBinary} back
 *   `scripts/build-bun-binary.mjs`, which compiles the CLI per target and
 *   records startup latency and binary size.
 *
 * Nothing here needs Bun installed: the audit reads text, and the compile
 * harness takes an injectable command runner so the tests can stand in for it.
 */
import { execFile } from 'node:child_process';
import { stat } from 'node:fs/promises';
import { extractSpecifiers } from '../wasm/denoVerifier.js';
import { stripCComments } from './bindingContract.js';

/** How much of a Node built-in Bun implements. */
export type BunSupport = 'full' | 'partial' | 'missing';

export interface BunModuleStatus {
  support: BunSupport;
  note?: string;
}

/**
 * Bun's Node.js compatibility matrix for the built-ins, snapshotted from
 * https://bun.sh/docs/runtime/nodejs-apis. Modules absent from this table are
 * treated as unknown and reported as `info`, never as errors.
 */
export const BUN_NODE_COMPAT: Readonly<Record<string, BunModuleStatus>> = {
  'node:assert': { support: 'full' },
  'node:buffer': { support: 'full' },
  'node:console': { support: 'full' },
  'node:dgram': { support: 'full' },
  'node:diagnostics_channel': { support: 'full' },
  'node:dns': { support: 'full' },
  'node:dns/promises': { support: 'full' },
  'node:events': { support: 'full' },
  'node:fs': { support: 'full' },
  'node:fs/promises': { support: 'full' },
  'node:http': { support: 'full' },
  'node:https': { support: 'full', note: 'APIs are implemented, but Agent is not always used.' },
  'node:net': { support: 'full' },
  'node:os': { support: 'full' },
  'node:path': { support: 'full' },
  'node:punycode': { support: 'full' },
  'node:querystring': { support: 'full' },
  'node:readline': { support: 'full' },
  'node:readline/promises': { support: 'full' },
  'node:stream': { support: 'full' },
  'node:stream/promises': { support: 'full' },
  'node:stream/web': { support: 'full' },
  'node:string_decoder': { support: 'full' },
  'node:timers': { support: 'full' },
  'node:timers/promises': { support: 'full' },
  'node:tty': { support: 'full' },
  'node:url': { support: 'full' },
  'node:zlib': { support: 'full' },
  'node:async_hooks': {
    support: 'partial',
    note: 'AsyncLocalStorage works; hook callbacks do not fire.',
  },
  'node:child_process': {
    support: 'partial',
    note: 'Missing proc.gid and proc.uid; IPC cannot send socket handles.',
  },
  'node:cluster': { support: 'partial', note: 'Load balancing between workers is Linux-only.' },
  'node:crypto': { support: 'partial', note: 'Missing secureHeapUsed, setEngine and setFips.' },
  'node:domain': { support: 'partial' },
  'node:http2': { support: 'partial', note: 'Client and server work; pushStream is missing.' },
  'node:inspector': { support: 'partial', note: 'Only the Profiler domain is available.' },
  'node:module': { support: 'partial', note: 'Missing syncBuiltinESMExports and Module.register.' },
  'node:perf_hooks': {
    support: 'partial',
    note: 'Missing createHistogram and monitorEventLoopDelay.',
  },
  'node:process': {
    support: 'partial',
    note: 'Missing process.binding and some process.report APIs.',
  },
  'node:tls': { support: 'partial', note: 'Missing tls.createSecurePair.' },
  'node:util': { support: 'partial', note: 'Missing getCallSite and some util.types helpers.' },
  'node:v8': { support: 'partial', note: 'Heap snapshots and serialize/deserialize only.' },
  'node:vm': { support: 'partial', note: 'Missing measureMemory and some module APIs.' },
  'node:wasi': { support: 'partial' },
  'node:worker_threads': {
    support: 'partial',
    note: 'Worker does not support stdin/stdout/stderr/trackedUnmanagedFds/resourceLimits options.',
  },
  'node:repl': { support: 'missing' },
  'node:sqlite': { support: 'missing', note: 'Use bun:sqlite instead.' },
  'node:test': { support: 'missing', note: 'Use bun:test instead.' },
  'node:trace_events': { support: 'missing' },
};

/** APIs inside a partially supported module that Bun does not implement. */
export const BUN_MISSING_APIS: readonly { module: string; member: string }[] = [
  { module: 'node:crypto', member: 'secureHeapUsed' },
  { module: 'node:crypto', member: 'setEngine' },
  { module: 'node:crypto', member: 'setFips' },
  { module: 'node:tls', member: 'createSecurePair' },
  { module: 'node:module', member: 'syncBuiltinESMExports' },
  { module: 'node:perf_hooks', member: 'createHistogram' },
  { module: 'node:perf_hooks', member: 'monitorEventLoopDelay' },
  { module: 'node:vm', member: 'measureMemory' },
  { module: 'node:http2', member: 'pushStream' },
  { module: 'node:process', member: 'binding' },
];

/** Built-ins importable without the `node:` prefix. */
const UNPREFIXED_BUILTINS = new Set(
  Object.keys(BUN_NODE_COMPAT)
    .map((specifier) => specifier.slice('node:'.length))
    .filter((name) => !['sqlite', 'test'].includes(name)),
);

export type BunFindingKind =
  | 'missing-builtin'
  | 'partial-builtin'
  | 'unknown-builtin'
  | 'missing-api'
  | 'exports'
  | 'bun-condition'
  | 'engines';

export interface BunCompatibilityFinding {
  kind: BunFindingKind;
  severity: 'error' | 'warning' | 'info';
  path: string;
  line?: number;
  specifier?: string;
  message: string;
}

export interface BunBuiltinUsage {
  specifier: string;
  support: BunSupport | 'unknown';
  files: string[];
}

export interface BunCompatibilityReport {
  ok: boolean;
  findings: BunCompatibilityFinding[];
  builtins: BunBuiltinUsage[];
  counts: Record<BunCompatibilityFinding['severity'], number>;
}

export interface BunVerifierOptions {
  matrix?: Readonly<Record<string, BunModuleStatus>>;
  missingApis?: readonly { module: string; member: string }[];
  /** Fail on warnings as well as errors. */
  strict?: boolean;
}

/**
 * Source with comments removed and string contents blanked, offsets kept.
 *
 * An API named in a message or a doc comment is not a call to it.
 */
export function codeOnly(source: string): string {
  return stripCComments(source).replace(
    /(['"`])((?:\\.|(?!\1)[^\\])*)\1/g,
    (_, quote: string, body: string) => `${quote}${body.replace(/[^\n]/g, ' ')}${quote}`,
  );
}

/** `fs` → `node:fs`; anything that is not a built-in → `undefined`. */
export function normalizeBuiltin(specifier: string): string | undefined {
  if (specifier.startsWith('node:')) return specifier;
  if (specifier.startsWith('bun:')) return undefined;
  return UNPREFIXED_BUILTINS.has(specifier) ? `node:${specifier}` : undefined;
}

/** Condition keys of one `exports` entry, in declaration order. */
function conditionKeys(target: unknown): string[] {
  return typeof target === 'object' && target !== null && !Array.isArray(target)
    ? Object.keys(target)
    : [];
}

export class BunCompatibilityVerifier {
  private readonly matrix: Readonly<Record<string, BunModuleStatus>>;
  private readonly missingApis: readonly { module: string; member: string }[];
  private readonly strict: boolean;

  constructor(options: BunVerifierOptions = {}) {
    this.matrix = options.matrix ?? BUN_NODE_COMPAT;
    this.missingApis = options.missingApis ?? BUN_MISSING_APIS;
    this.strict = options.strict ?? false;
  }

  /**
   * Checks the `exports` map the way Bun resolves it.
   *
   * Bun honours a `bun` condition ahead of `import`, which lets a package
   * point Bun at its TypeScript source or a Bun-specific build. Its absence is
   * a hint, not a defect, so it is `info`. A condition after `default` can
   * never match in any runtime, so that ordering is an error.
   */
  auditPackageJson(pkg: unknown, path = 'package.json'): BunCompatibilityFinding[] {
    const findings: BunCompatibilityFinding[] = [];
    if (typeof pkg !== 'object' || pkg === null) {
      return [
        { kind: 'exports', severity: 'error', path, message: 'package.json is not an object.' },
      ];
    }
    const manifest = pkg as Record<string, unknown>;

    const engines = manifest.engines as Record<string, unknown> | undefined;
    if (engines?.bun === undefined) {
      findings.push({
        kind: 'engines',
        severity: 'info',
        path,
        message: 'engines has no "bun" range; Bun users get no signal of the supported version.',
      });
    }

    const exportsField = manifest.exports;
    if (exportsField === undefined) {
      findings.push({
        kind: 'exports',
        severity: 'warning',
        path,
        message: 'No "exports" map; Bun falls back to "main" and exposes every internal file.',
      });
      return findings;
    }

    const entries: [string, unknown][] =
      typeof exportsField === 'string' ||
      conditionKeys(exportsField).every((key) => !key.startsWith('.'))
        ? [['.', exportsField]]
        : Object.entries(exportsField as Record<string, unknown>);

    for (const [subpath, target] of entries) {
      const targets =
        typeof target === 'string'
          ? [target]
          : Object.values((target ?? {}) as Record<string, unknown>);
      for (const value of targets) {
        if (typeof value === 'string' && !value.startsWith('./')) {
          findings.push({
            kind: 'exports',
            severity: 'error',
            path,
            specifier: subpath,
            message: `exports["${subpath}"] target "${value}" must start with "./".`,
          });
        }
      }

      const keys = conditionKeys(target);
      if (keys.length === 0) continue;
      const defaultIndex = keys.indexOf('default');
      if (defaultIndex !== -1 && defaultIndex !== keys.length - 1) {
        findings.push({
          kind: 'exports',
          severity: 'error',
          path,
          specifier: subpath,
          message: `exports["${subpath}"] lists conditions after "default"; they can never match.`,
        });
      }
      if (!keys.includes('import') && !keys.includes('default') && !keys.includes('bun')) {
        findings.push({
          kind: 'exports',
          severity: 'warning',
          path,
          specifier: subpath,
          message: `exports["${subpath}"] has no "import", "bun" or "default" condition for an ESM runtime.`,
        });
      }
      if (!keys.includes('bun')) {
        findings.push({
          kind: 'bun-condition',
          severity: 'info',
          path,
          specifier: subpath,
          message: `exports["${subpath}"] has no "bun" condition; Bun resolves the Node "import" build.`,
        });
      }
    }

    return findings;
  }

  /** Checks every built-in a module imports against the compatibility matrix. */
  auditSources(files: { path: string; source: string }[]): {
    findings: BunCompatibilityFinding[];
    builtins: BunBuiltinUsage[];
  } {
    const findings: BunCompatibilityFinding[] = [];
    const usage = new Map<string, BunBuiltinUsage>();

    for (const file of files) {
      const imported = new Set<string>();
      for (const entry of extractSpecifiers(file.path, file.source)) {
        const builtin = normalizeBuiltin(entry.specifier);
        if (builtin === undefined || imported.has(builtin)) continue;
        imported.add(builtin);

        const status = this.matrix[builtin];
        const record = usage.get(builtin) ?? {
          specifier: builtin,
          support: status?.support ?? 'unknown',
          files: [],
        };
        record.files.push(file.path);
        usage.set(builtin, record);

        const note = status?.note === undefined ? '' : ` ${status.note}`;
        if (status === undefined) {
          findings.push({
            kind: 'unknown-builtin',
            severity: 'info',
            path: file.path,
            line: entry.line,
            specifier: builtin,
            message: `${builtin} is not in the Bun compatibility matrix; verify it under Bun.`,
          });
        } else if (status.support === 'missing') {
          findings.push({
            kind: 'missing-builtin',
            severity: 'error',
            path: file.path,
            line: entry.line,
            specifier: builtin,
            message: `${builtin} is not implemented by Bun.${note}`,
          });
        } else if (status.support === 'partial') {
          findings.push({
            kind: 'partial-builtin',
            severity: 'info',
            path: file.path,
            line: entry.line,
            specifier: builtin,
            message: `${builtin} is partially implemented by Bun.${note}`,
          });
        }
      }

      const code = codeOnly(file.source);
      for (const { module, member } of this.missingApis) {
        // `process` is a global, so it needs no import to be reachable.
        if (!imported.has(module) && module !== 'node:process') continue;
        const call =
          module === 'node:process'
            ? new RegExp(`\\bprocess\\.${member}\\b`)
            : new RegExp(`\\b${member}\\b`);
        const match = call.exec(code);
        if (match === null) continue;
        findings.push({
          kind: 'missing-api',
          severity: 'error',
          path: file.path,
          line: file.source.slice(0, match.index).split('\n').length,
          specifier: module,
          message: `${module} ${member} is not implemented by Bun and throws when called.`,
        });
      }
    }

    const builtins = [...usage.values()].sort((a, b) => a.specifier.localeCompare(b.specifier));
    return { findings, builtins };
  }

  verify(input: {
    packageJson?: unknown;
    files: { path: string; source: string }[];
  }): BunCompatibilityReport {
    const sources = this.auditSources(input.files);
    const findings = [
      ...(input.packageJson === undefined ? [] : this.auditPackageJson(input.packageJson)),
      ...sources.findings,
    ];
    const counts = { error: 0, warning: 0, info: 0 };
    for (const finding of findings) counts[finding.severity]++;
    return {
      ok: counts.error === 0 && (!this.strict || counts.warning === 0),
      findings,
      builtins: sources.builtins,
      counts,
    };
  }
}

/** Human-readable report for the `audit-bun-compat` command. */
export function renderBunReport(report: BunCompatibilityReport): string {
  const lines = ['Bun runtime compatibility', ''];
  const partial = report.builtins.filter((builtin) => builtin.support !== 'full');
  lines.push(
    `Built-ins: ${report.builtins.length} imported, ${
      report.builtins.length - partial.length
    } fully supported by Bun.`,
  );
  for (const builtin of partial) {
    lines.push(
      `  ${builtin.support.padEnd(8)} ${builtin.specifier} (${builtin.files.length} files)`,
    );
  }
  lines.push('');
  const shown = report.findings.filter((finding) => finding.kind !== 'partial-builtin');
  for (const finding of shown) {
    const where = finding.line === undefined ? finding.path : `${finding.path}:${finding.line}`;
    lines.push(`${finding.severity.padEnd(7)} ${where}  ${finding.message}`);
  }
  if (shown.length > 0) lines.push('');
  lines.push(
    `${report.counts.error} errors, ${report.counts.warning} warnings, ${report.counts.info} info — ${
      report.ok ? 'compatible' : 'NOT compatible'
    } with Bun.`,
  );
  return `${lines.join('\n')}\n`;
}

/* ------------------------------------------------------------------------ */
/* Single-executable compile harness                                         */
/* ------------------------------------------------------------------------ */

/** Release target → `bun build --compile --target` value. */
export const BUN_COMPILE_TARGETS: Readonly<Record<string, string>> = {
  'linux-x64': 'bun-linux-x64',
  'darwin-arm64': 'bun-darwin-arm64',
  'windows-x64': 'bun-windows-x64',
};

export interface BunCompilePlan {
  target: string;
  bunTarget: string;
  outfile: string;
  /** Arguments for the `bun` executable. */
  args: string[];
}

/** The `bun build --compile` invocation for one release target. */
export function planBunCompile(
  target: string,
  options: { entry?: string; outDir?: string; minify?: boolean } = {},
): BunCompilePlan {
  const bunTarget = BUN_COMPILE_TARGETS[target];
  if (bunTarget === undefined) {
    throw new Error(
      `Unknown Bun target "${target}". Expected one of: ${Object.keys(BUN_COMPILE_TARGETS).join(', ')}.`,
    );
  }
  const outDir = options.outDir ?? 'release';
  const suffix = target.startsWith('windows') ? '.exe' : '';
  const outfile = `${outDir}/stellar-toml-lint-bun-${target}${suffix}`;
  const args = ['build', options.entry ?? 'dist/cli.js', '--compile', `--target=${bunTarget}`];
  if (options.minify ?? true) args.push('--minify');
  args.push('--outfile', outfile);
  return { target, bunTarget, outfile, args };
}

export interface CommandResult {
  code: number;
  stdout: string;
  stderr: string;
}

/** Runs a command to completion. Rejects only when it cannot be started. */
export type CommandRunner = (command: string, args: string[]) => Promise<CommandResult>;

/** A {@link CommandRunner} backed by `child_process.execFile`. */
export function nodeCommandRunner(): CommandRunner {
  return (command, args) =>
    new Promise((resolvePromise, reject) => {
      execFile(command, args, { maxBuffer: 16 * 1024 * 1024 }, (error, stdout, stderr) => {
        const code = (error as { code?: unknown } | null)?.code;
        if (typeof code === 'string') {
          reject(error);
          return;
        }
        resolvePromise({ code: typeof code === 'number' ? code : 0, stdout, stderr });
      });
    });
}

/**
 * The installed Bun version, or `null` when there is no usable `bun`.
 *
 * Node-only machines are the common case, so a missing binary is an answer,
 * not an error: callers skip the live compile instead of failing.
 */
export async function detectBun(run: CommandRunner = nodeCommandRunner()): Promise<string | null> {
  try {
    const result = await run('bun', ['--version']);
    const version = result.stdout.trim();
    return result.code === 0 && /^\d+\.\d+\.\d+/.test(version) ? version : null;
  } catch {
    return null;
  }
}

export interface BinaryBenchmark {
  binary: string;
  sizeBytes: number;
  runs: number;
  startupMs: { median: number; min: number; max: number };
}

export interface BenchmarkOptions {
  runs?: number;
  args?: string[];
  run?: CommandRunner;
  sizeOf?: (path: string) => Promise<number>;
  now?: () => number;
}

/** Startup latency (time to `--version`) and on-disk size of a binary. */
export async function benchmarkBinary(
  binary: string,
  options: BenchmarkOptions = {},
): Promise<BinaryBenchmark> {
  const runs = Math.max(1, options.runs ?? 5);
  const run = options.run ?? nodeCommandRunner();
  const now = options.now ?? (() => performance.now());
  const sizeOf = options.sizeOf ?? (async (path: string) => (await stat(path)).size);
  const args = options.args ?? ['--version'];

  const samples: number[] = [];
  for (let i = 0; i < runs; i++) {
    const started = now();
    const result = await run(binary, args);
    const elapsed = now() - started;
    if (result.code !== 0) {
      throw new Error(
        `${binary} ${args.join(' ')} exited with ${result.code}: ${result.stderr.trim()}`,
      );
    }
    samples.push(elapsed);
  }

  const sorted = [...samples].sort((a, b) => a - b);
  const middle = Math.floor(sorted.length / 2);
  const median =
    sorted.length % 2 === 0
      ? ((sorted[middle - 1] as number) + (sorted[middle] as number)) / 2
      : (sorted[middle] as number);

  return {
    binary,
    sizeBytes: await sizeOf(binary),
    runs,
    startupMs: {
      median: Math.round(median * 100) / 100,
      min: Math.round((sorted[0] as number) * 100) / 100,
      max: Math.round((sorted[sorted.length - 1] as number) * 100) / 100,
    },
  };
}
